package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const startTimeout = 20 * time.Second
const stopTimeout = 8 * time.Second

const inputDialog = `
on run argv
	try
		set resultDialog to display dialog (item 1 of argv) default answer "" with hidden answer buttons {"Отмена", "Подключить"} default button 2 cancel button 1 with title "High Sierra VLESS"
		return text returned of resultDialog
	on error number -128
		return ""
	end try
end run
`

const messageDialog = `
on run argv
	display dialog (item 1 of argv) buttons {item 2 of argv} default button 1 with title "High Sierra VLESS"
end run
`

const authorizeWorker = `
on run argv
	set executablePath to quoted form of (item 1 of argv)
	set socketPath to quoted form of (item 2 of argv)
	set commandLine to "exec " & executablePath & " worker " & socketPath
	do shell script commandLine with administrator privileges
end run
`

func dialog(ctx context.Context, script string, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, "/usr/bin/osascript", append([]string{"-e", script}, args...)...)
}

func selfPath() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(path)
}

func runGUI() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	prompt := "Вставьте ссылку vless:// от вашего провайдера."
	for ctx.Err() == nil {
		raw, err := dialog(ctx, inputDialog, prompt).Output()
		if err != nil {
			return err
		}
		link := strings.TrimSpace(string(raw))
		if link == "" {
			return nil
		}
		if _, err := parseLink(link); err != nil {
			prompt = err.Error() + "\n\nВставьте ссылку vless://."
			continue
		}
		err = guiSession(ctx, link)
		if err != nil && ctx.Err() == nil {
			_ = dialog(ctx, messageDialog, err.Error(), "Закрыть").Run()
		}
		return nil
	}
	return nil
}

func guiSession(ctx context.Context, link string) error {
	executable, err := selfPath()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("/tmp", "hs-vless-")
	if err != nil {
		return errors.New("не удалось создать канал для запуска туннеля")
	}
	defer os.RemoveAll(dir)
	socketPath := filepath.Join(dir, "control")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		return errors.New("не удалось открыть канал для запуска туннеля")
	}
	defer listener.Close()

	authContext, cancelAuth := context.WithCancel(ctx)
	defer cancelAuth()
	auth := dialog(authContext, authorizeWorker, executable, socketPath)
	if err := auth.Start(); err != nil {
		return errors.New("не удалось открыть запрос прав администратора")
	}
	authDone := make(chan error, 1)
	go func() {
		authDone <- auth.Wait()
		listener.Close()
	}()
	conn, err := listener.AcceptUnix()
	if err != nil {
		return errors.New("для запуска системного туннеля подтвердите запрос macOS")
	}
	defer conn.Close()
	listener.Close()

	_ = conn.SetDeadline(time.Now().Add(startTimeout + time.Second))
	if _, err := fmt.Fprintln(conn, link); err != nil {
		return errors.New("не удалось передать профиль туннелю")
	}
	status := make(chan string, 2)
	go func() {
		defer close(status)
		scanner := bufio.NewScanner(conn)
		for scanner.Scan() {
			status <- scanner.Text()
		}
	}()
	select {
	case message, open := <-status:
		if !open {
			return errors.New("движок завершился до запуска туннеля")
		}
		if message != "READY" {
			return errors.New(message)
		}
	case <-ctx.Done():
		return nil
	}
	_ = conn.SetDeadline(time.Time{})

	activeContext, cancelActive := context.WithCancel(ctx)
	defer cancelActive()
	disconnect := make(chan error, 1)
	go func() {
		disconnect <- dialog(activeContext, messageDialog, "Туннель запущен. Оставьте это окно открытым, пока пользуетесь подключением.", "Отключить").Run()
	}()
	select {
	case message, open := <-status:
		if open {
			return errors.New(message)
		}
		return errors.New("туннель завершился")
	case <-disconnect:
	case <-ctx.Done():
	}
	conn.Close()
	select {
	case err := <-authDone:
		if err != nil && ctx.Err() == nil {
			return errors.New("движок завершился с ошибкой при отключении")
		}
	case <-time.After(stopTimeout + time.Second):
		return errors.New("движок не подтвердил отключение")
	}
	return nil
}

func runWorker(socketPath string) error {
	if os.Geteuid() != 0 {
		return errors.New("для системного туннеля требуются права администратора")
	}
	conn, err := net.DialTimeout("unix", socketPath, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReaderSize(conn, maxLinkLength+2)
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Time{})
	config, err := configFromLink(string(line))
	if err != nil {
		fmt.Fprintln(conn, err)
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	go func() {
		_, _ = reader.ReadByte()
		stop()
	}()
	ready := func() { _, _ = fmt.Fprintln(conn, "READY") }
	if err := runEngine(ctx, config, ready); err != nil {
		_, _ = fmt.Fprintln(conn, err)
		return err
	}
	return nil
}

func connectCLI() error {
	if os.Geteuid() != 0 {
		return errors.New("для системного туннеля запустите команду connect через sudo")
	}
	link, err := readLink(os.Stdin)
	if err != nil {
		return err
	}
	config, err := configFromLink(link)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	return runEngine(ctx, config, func() {
		fmt.Println("Туннель запущен. Для отключения нажмите Ctrl+C.")
	})
}

func runEngine(ctx context.Context, config []byte, onReady func()) error {
	lock, err := syscall.Open("/var/run/high-sierra-vless.lock", syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_RDWR, 0600)
	if err != nil {
		return errors.New("не удалось открыть блокировку туннеля")
	}
	defer syscall.Close(lock)
	if err := syscall.Flock(lock, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("туннель уже запущен")
	}
	if ctx.Err() != nil {
		return nil
	}
	executable, err := selfPath()
	if err != nil {
		return err
	}
	engine := filepath.Join(filepath.Dir(executable), "..", "Resources", "sing-box")
	work, err := os.MkdirTemp("/private/var/tmp", "hs-vless-")
	if err != nil {
		return errors.New("не удалось выделить рабочий каталог движка")
	}
	defer os.RemoveAll(work)

	ready := make(chan struct{})
	log := &startupLog{ready: ready}
	cmd := exec.Command(engine, "run", "--disable-color", "-D", work, "-c", "stdin")
	cmd.Dir = work
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/var/root", "TMPDIR=" + work}
	cmd.Stdin = bytes.NewReader(config)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		return errors.New("не удалось запустить встроенный sing-box. Распакуйте приложение заново")
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	timer := time.NewTimer(startTimeout)
	defer timer.Stop()
	select {
	case <-ready:
		onReady()
	case <-exited:
		return errors.New("sing-box не запустил туннель. Проверьте профиль и состояние сети")
	case <-timer.C:
		stopProcess(cmd.Process, exited)
		return errors.New("истекло время запуска туннеля")
	case <-ctx.Done():
		stopProcess(cmd.Process, exited)
		return nil
	}
	select {
	case <-exited:
		return errors.New("движок завершил работу. Подключитесь снова")
	case <-ctx.Done():
		stopProcess(cmd.Process, exited)
		return nil
	}
}

func stopProcess(process *os.Process, exited <-chan error) {
	_ = process.Signal(syscall.SIGTERM)
	select {
	case <-exited:
	case <-time.After(stopTimeout):
		_ = process.Kill()
		<-exited
	}
}

type startupLog struct {
	ready chan struct{}
	tail  string
}

func (log *startupLog) Write(data []byte) (int, error) {
	if log.ready != nil {
		text := log.tail + string(data)
		if strings.Contains(text, "sing-box started") {
			close(log.ready)
			log.ready = nil
			log.tail = ""
		} else if len(text) > 64 {
			log.tail = text[len(text)-64:]
		} else {
			log.tail = text
		}
	}
	return len(data), nil
}

var _ io.Writer = (*startupLog)(nil)
