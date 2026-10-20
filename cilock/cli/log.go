// Copyright 2025 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cli

import (
	"os"

	"github.com/sirupsen/logrus"
)

type logrusLogger struct {
	l *logrus.Logger
	// format is l's formatter. The root binds --no-color to its DisableColors
	// field, so the switch holds from the moment pflag parses it, before any
	// line is logged.
	format *logrus.TextFormatter
}

// noColorEnv is the no-color.org switch: present and not empty disables colour.
const noColorEnv = "NO_COLOR"

func newLogger() *logrusLogger { return newLoggerWith(os.Getenv(noColorEnv)) }

// newLoggerWith builds the CLI logger for one NO_COLOR value. logrus colours
// only a terminal, and DisableColors wins over that and over ForceColors, so a
// non-empty value means no escape sequence is written.
func newLoggerWith(noColor string) *logrusLogger {
	l := logrus.New()
	l.Out = os.Stderr
	f := &logrus.TextFormatter{
		DisableLevelTruncation: true,
		PadLevelText:           true,
		DisableTimestamp:       true,
		DisableColors:          noColor != "",
	}

	l.SetFormatter(f)
	return &logrusLogger{l: l, format: f}
}

func (l *logrusLogger) SetLevel(levelStr string) error {
	level, err := logrus.ParseLevel(levelStr)
	if err != nil {
		return err
	}

	l.l.SetLevel(level)
	return nil
}

func (l *logrusLogger) Errorf(format string, args ...interface{}) {
	l.l.Errorf(format, args...)
}

func (l *logrusLogger) Error(args ...interface{}) {
	l.l.Error(args...)
}

func (l *logrusLogger) Warnf(format string, args ...interface{}) {
	l.l.Warnf(format, args...)
}

func (l *logrusLogger) Warn(args ...interface{}) {
	l.l.Warn(args...)
}

func (l *logrusLogger) Debugf(format string, args ...interface{}) {
	l.l.Debugf(format, args...)
}

func (l *logrusLogger) Debug(args ...interface{}) {
	l.l.Debug(args...)
}

func (l *logrusLogger) Infof(format string, args ...interface{}) {
	l.l.Infof(format, args...)
}

func (l *logrusLogger) Info(args ...interface{}) {
	l.l.Info(args...)
}
