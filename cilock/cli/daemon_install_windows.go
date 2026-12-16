// Copyright 2026 TestifySec, Inc.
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

//go:build windows

package cli

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"unsafe"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/spf13/cobra"
	"golang.org/x/sys/windows"
)

// installNotice is said before the Windows administrator prompt appears
// (Cole, 2026-12-07, #25387).
const installNotice = "cilockd runs as its own system user so your agent cannot read its keys or change what it measures.\n" +
	"Windows will now ask you once to approve that (an administrator prompt). Nothing else needs it after this.\n"

// doctorLoginService is daemon-login-service on Windows, where cilockd is a
// service and daemon-reachable reports it.
func doctorLoginService() DoctorCheck {
	return DoctorCheck{Name: checkNameDaemonLoginService, Status: doctorSkip, Detail: "on Windows cilockd is a service under its own account, not a login service; " + checkNameDaemonReachable + " reports it"}
}

// daemonInstallCmds are `cilock daemon install` and `uninstall`: the install
// plan `render --platform windows` prints, executed. Run unelevated, each
// relaunches itself once through the Windows administrator prompt; run from
// an elevated prompt, each just runs.
func daemonInstallCmds() []*cobra.Command {
	var user, ownerSID, logID, callerSID, imageID string
	install := &cobra.Command{
		Use:          "install",
		SilenceUsage: true,
		Short:        "Install cilockd as a Windows service under its own account (one administrator prompt)",
		Args:         cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// First, before anything the command line asks for: open this
			// process's own image and hold it, so the bytes that get installed
			// are the ones Windows started, not whatever the path names later.
			img, err := cilockd.CaptureSelfImage()
			if err != nil {
				return err
			}
			defer func() { _ = img.Close() }()
			owner, err := resolveInstallOwner(user, ownerSID)
			if err != nil {
				return err
			}
			return runPlanElevated(cmd, img, []string{"daemon", "install", "--owner-sid", owner}, logID, callerSID, imageID,
				func(w io.Writer, pre []cilockd.RecordEntry, keep string) error {
					return (&cilockd.Installer{Owner: owner, Log: w, Image: img, PreCreated: pre, KeepFile: keep}).Run(cilockd.WindowsInstallPlan())
				})
		},
	}
	install.Flags().StringVar(&user, "user", "", "Account (name or SID) cilockd serves; default is the person running this command")
	install.Flags().StringVar(&ownerSID, "owner-sid", "", "SID cilockd serves (set by the relaunch)")
	install.Flags().StringVar(&logID, "log-id", "", "Name of the log the elevated run makes (set by the relaunch)")
	install.Flags().StringVar(&callerSID, "caller-sid", "", "SID that may read that log (set by the relaunch)")
	install.Flags().StringVar(&imageID, "image-id", "", "Identity of the program that asked for the elevation (set by the relaunch)")
	_ = install.Flags().MarkHidden("image-id")
	_ = install.Flags().MarkHidden("owner-sid")
	_ = install.Flags().MarkHidden("log-id")
	_ = install.Flags().MarkHidden("caller-sid")

	var ulogID, ucaller, uimageID string
	uninstall := &cobra.Command{
		Use:          "uninstall",
		SilenceUsage: true,
		Short:        "Stop and remove the cilockd service, and the files and state its install record names (one administrator prompt)",
		Args:         cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			img, err := cilockd.CaptureSelfImage()
			if err != nil {
				return err
			}
			defer func() { _ = img.Close() }()
			return runPlanElevated(cmd, img, []string{"daemon", "uninstall"}, ulogID, ucaller, uimageID,
				func(w io.Writer, pre []cilockd.RecordEntry, keep string) error {
					return (&cilockd.Installer{Log: w, Image: img, PreCreated: pre, KeepFile: keep}).Run(cilockd.WindowsUninstallPlan())
				})
		},
	}
	uninstall.Flags().StringVar(&ulogID, "log-id", "", "Name of the log the elevated run makes (set by the relaunch)")
	uninstall.Flags().StringVar(&ucaller, "caller-sid", "", "SID that may read that log (set by the relaunch)")
	uninstall.Flags().StringVar(&uimageID, "image-id", "", "Identity of the program that asked for the elevation (set by the relaunch)")
	_ = uninstall.Flags().MarkHidden("image-id")
	_ = uninstall.Flags().MarkHidden("log-id")
	_ = uninstall.Flags().MarkHidden("caller-sid")
	return []*cobra.Command{install, uninstall}
}

func resolveInstallOwner(user, ownerSID string) (string, error) {
	switch {
	case ownerSID != "":
		return ownerSID, nil
	case user != "":
		sid, _, _, err := windows.LookupSID("", user)
		if err != nil {
			if _, perr := windows.StringToSid(user); perr == nil {
				return user, nil
			}
			return "", fmt.Errorf("--user %q: %w", user, err)
		}
		return sid.String(), nil
	}
	return cilockd.ProcessSID()
}

// runPlanElevated runs do now when this process is elevated. With a log id it
// is the relaunched child: it makes its own log under an administrator-owned
// directory (the caller can read that file and nothing more) and never opens a
// path the unelevated caller named. Without one it writes to the command's
// output. When not elevated it says why, picks a log name, relaunches itself
// once through the Windows administrator prompt, waits, and prints what the
// child logged.
func runPlanElevated(cmd *cobra.Command, img *cilockd.SelfImage, args []string, logID, callerSID, imageID string, do func(io.Writer, []cilockd.RecordEntry, string) error) error {
	out := cmd.OutOrStdout()
	if windows.GetCurrentProcessToken().IsElevated() {
		if logID == "" {
			return do(out, nil, "")
		}
		// This is the relaunched child: it must be the program that asked for
		// the prompt. A path redirected between the parent's start and this
		// process's start would otherwise be installed as the service.
		if err := img.RequireSameAs(imageID); err != nil {
			return err
		}
		lg, err := cilockd.CreateInstallLog(logID, callerSID)
		if err != nil {
			return err
		}
		defer func() { _ = lg.Close() }()
		err = do(lg, lg.Created, lg.Path)
		if err != nil {
			_, _ = fmt.Fprintln(lg, "FAILED:", err)
		}
		return err
	}
	_, _ = fmt.Fprint(out, installNotice)
	caller, err := cilockd.ProcessSID()
	if err != nil {
		return err
	}
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	id := hex.EncodeToString(rnd[:])
	logPath, err := cilockd.InstallLogPath(id)
	if err != nil {
		return err
	}
	code, err := relaunchElevated(img.FinalPath, append(args, "--log-id", id, "--caller-sid", caller, "--image-id", img.ID.Token()))
	// The elevated child made the log and granted this user read access to
	// that one file. Read it by name; this process never created or wrote it.
	if b, rerr := os.ReadFile(logPath); rerr == nil {
		_, _ = out.Write(b)
	} else if err == nil && code != 0 {
		_, _ = fmt.Fprintf(out, "(the elevated run left no readable log at %s)\n", logPath)
	}
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("the elevated run failed (exit %d)", code)
	}
	return nil
}

type shellExecuteInfo struct {
	cbSize       uint32
	fMask        uint32
	hwnd         uintptr
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     uintptr
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    uintptr
	dwHotKey     uint32
	hIcon        uintptr
	hProcess     windows.Handle
}

const seeMaskNoCloseProcess = 0x40

// relaunchElevated runs the executable the caller captured (the file this process
// runs from, as its held handle names it) with args through the "runas" verb,
// which shows the one administrator prompt, and returns its exit code.
func relaunchElevated(exe string, args []string) (uint32, error) {
	verb, _ := windows.UTF16PtrFromString("runas")
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return 0, err
	}
	params, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(args))
	if err != nil {
		return 0, err
	}
	info := shellExecuteInfo{fMask: seeMaskNoCloseProcess, lpVerb: verb, lpFile: file, lpParameters: params, nShow: windows.SW_HIDE}
	info.cbSize = uint32(unsafe.Sizeof(info))
	r, _, e := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW").Call(uintptr(unsafe.Pointer(&info)))
	if r == 0 {
		return 0, fmt.Errorf("the administrator prompt did not run (declined, or not available here): %w", e)
	}
	defer func() { _ = windows.CloseHandle(info.hProcess) }()
	if _, err := windows.WaitForSingleObject(info.hProcess, windows.INFINITE); err != nil {
		return 0, err
	}
	var code uint32
	if err := windows.GetExitCodeProcess(info.hProcess, &code); err != nil {
		return 0, err
	}
	return code, nil
}
