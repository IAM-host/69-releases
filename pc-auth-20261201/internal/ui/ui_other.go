//go:build !windows

package ui

import "errors"

func Run(_ Actions) error {
	return errors.New("이 프로그램은 Windows에서 실행해야 합니다")
}
