//go:build !darwin

package main

import "errors"

var errPlatform = errors.New("для запуска туннеля требуется macOS")

func runGUI() error          { return errPlatform }
func connectCLI() error      { return errPlatform }
func runWorker(string) error { return errPlatform }
