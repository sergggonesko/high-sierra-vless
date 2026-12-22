package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const appName = "High Sierra VLESS"
const version = "0.1.0"

func readLink(input io.Reader) (string, error) {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 1024), maxLinkLength+2)
	if !scanner.Scan() {
		return "", errors.New("не удалось прочитать ссылку vless://")
	}
	return scanner.Text(), nil
}

func configFromLink(link string) ([]byte, error) {
	outbound, err := parseLink(link)
	if err != nil {
		return nil, err
	}
	return tunnelConfig(outbound)
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 || len(args) == 1 && strings.HasPrefix(args[0], "-psn_") {
		return runGUI()
	}
	switch {
	case len(args) == 1 && args[0] == "version":
		fmt.Println(appName, version)
		return nil
	case len(args) == 1 && args[0] == "config":
		link, err := readLink(os.Stdin)
		if err != nil {
			return err
		}
		config, err := configFromLink(link)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(os.Stdout, string(config))
		return err
	case len(args) == 1 && args[0] == "connect":
		return connectCLI()
	case len(args) == 2 && args[0] == "worker":
		return runWorker(args[1])
	case len(args) == 1 && (args[0] == "--help" || args[0] == "-h"):
		fmt.Println("High Sierra VLESS — connect | config | version")
		fmt.Println("Команды connect и config читают ссылку vless:// из стандартного ввода.")
		return nil
	default:
		return errors.New("неизвестная команда. Справка открывается с --help")
	}
}
