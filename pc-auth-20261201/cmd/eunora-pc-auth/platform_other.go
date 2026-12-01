//go:build !windows

package main

import (
	"errors"
	"fmt"
)

func openWebsite() error          { return errors.New("Windows에서 실행해 주세요") }
func fatalMessage(message string) { fmt.Println(message) }
