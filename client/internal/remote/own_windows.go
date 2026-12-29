package remote

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows"

	"proidentity/remote/papers"
	"proidentity/remote/update"
)

// AgentHere says whether this computer has the agent already.
func AgentHere() bool {
	programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return true
	}
	_, err = os.Stat(filepath.Join(programs, "ProIdentity Agent", "agent.exe"))
	return !errors.Is(err, os.ErrNotExist)
}

// InstallAgent starts our installer. Windows asks for an administrator and names our company.
func InstallAgent(address, lineCode string, fetch Fetch) error {
	word, err := papers.Word(address, lineCode)
	if err != nil {
		return problem(codeServer, err)
	}
	folder, err := os.MkdirTemp("", "ProIdentity-Agent-")
	if err != nil {
		return problem(codeInstall, err)
	}
	defer os.RemoveAll(folder)
	path := filepath.Join(folder, papers.MSIName(word))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return problem(codeInstall, err)
	}
	want, err := fetch("windows-amd64-setup", f)
	if e := f.Close(); err == nil && e != nil {
		err = problem(codeInstall, e)
	}
	if err != nil {
		return err
	}
	// From here on until the end nobody can change or replace the file, and it is checked once more like this.
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return problem(codeInstall, err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return problem(codeInstall, err)
	}
	held := os.NewFile(uintptr(h), path)
	defer held.Close()
	if err := update.Copy(io.Discard, held, want); err != nil {
		return problem(codeNotOurs, err)
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return problem(codeInstall, err)
	}
	err = exec.Command(filepath.Join(system, "msiexec.exe"), "/i", path, "/qb", "/norestart").Run()
	if e, ok := errors.AsType[*exec.ExitError](err); ok {
		switch e.ExitCode() {
		case 3010, 1641: // it wants a new start of Windows
			return nil
		case 1602, 1223, 1925: // cancelled, or nobody has given the rights
			return installed(true, nil)
		}
	}
	if err != nil {
		return installed(false, err)
	}
	return nil
}
