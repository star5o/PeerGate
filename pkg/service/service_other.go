//go:build android || (!linux && !darwin && !windows)

package service

import (
	"context"
	"errors"
)

func RunIfService(_ func(ctx context.Context) error) (bool, error) { return false, nil }
func Install(_ Config) error                                        { return errors.New("system service not supported on this platform") }
func Uninstall() error                                              { return errors.New("system service not supported on this platform") }
func Start() error                                                  { return errors.New("system service not supported on this platform") }
func Stop() error                                                   { return errors.New("system service not supported on this platform") }
func GetStatus() StatusInfo                                         { return StatusInfo{Manager: "unsupported", Detail: "not supported"} }
