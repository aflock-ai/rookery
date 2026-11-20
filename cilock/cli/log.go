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
	"bytes"
	"io"
	"os"
	"runtime"

	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/sirupsen/logrus"
	"golang.org/x/term"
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

	l.SetFormatter(markerSafeFormatter{f})
	return &logrusLogger{l: l, format: f}
}

// markerSafeFormatter writes the GitHub Actions legacy command marker "##["
// as #\x23[ in every formatted line. Log messages carry text from policies
// and evidence (a rego deny message in a rejection reason), and the Actions
// runner reads "##[" anywhere in a line as a command, quoted or not. It
// rewrites the formatted line, after quoting, so the escape sits inside a
// quoted field and unquotes back to "##[", while a message that held the
// text `#\x23[` was quoted to `#\\x23[` and stays distinct. A line without
// the marker is unchanged.
//
// That is the one escape writeUntrusted's lines get that a log line still
// needs: every line starts "level=", so none begins with "::", and the
// formatter %q-quotes a message holding a control character, a separator or
// a bidi control. It applies on every runner, not only under GITHUB_ACTIONS:
// a log is often replayed into another CI, the escape is visible, and cilock
// logs no "##[" of its own. Its one intentional workflow command (::error,
// evidenceloss.go) is written straight to the stream, not through the logger.
//
// With colours on (a terminal, or ForceColors) logrus writes the message
// unquoted, so there the message's control characters are escaped first
// (escapeControls), as quoting does otherwise.
type markerSafeFormatter struct{ *logrus.TextFormatter }

func (f markerSafeFormatter) Format(e *logrus.Entry) ([]byte, error) {
	if f.colored(e.Logger.Out) {
		if msg := escapeControls(e.Message); msg != e.Message {
			escaped := *e
			escaped.Message = msg
			e = &escaped
		}
	}
	b, err := f.TextFormatter.Format(e)
	if !bytes.Contains(b, []byte("##[")) {
		return b, err
	}
	return bytes.ReplaceAll(b, []byte("##["), []byte(`#\x23[`)), err
}

// colored is logrus's own choice (TextFormatter.isColored, unexported): forced,
// or a terminal off Windows, unless colours are disabled.
func (f markerSafeFormatter) colored(out io.Writer) bool {
	if f.DisableColors {
		return false
	}
	if f.ForceColors {
		return true
	}
	file, ok := out.(*os.File)
	return ok && runtime.GOOS != "windows" && term.IsTerminal(int(file.Fd())) //nolint:gosec // G115: a file descriptor fits an int
}

func (l *logrusLogger) SetLevel(levelStr string) error {
	level, err := logrus.ParseLevel(levelStr)
	if err != nil {
		return err
	}

	l.l.SetLevel(level)
	return nil
}

// debugLogging reports whether the CLI logger is at --log-level debug or
// finer. Any other logger (a test's capture, the silent one) is not.
func debugLogging() bool {
	l, ok := log.GetLogger().(*logrusLogger)
	return ok && l.l.IsLevelEnabled(logrus.DebugLevel)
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
