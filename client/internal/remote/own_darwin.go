package remote

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"strings"

	"proidentity/remote/papers"
)

// AgentHere says whether this computer has the agent already.
func AgentHere() bool {
	_, err := os.Stat("/Library/ProIdentity Agent/bin/agent")
	return !errors.Is(err, os.ErrNotExist)
}

// InstallAgent runs our script. macOS asks for an administrator. The script goes there in the command itself, so nobody can
// change it between our check and its start.
func InstallAgent(address, lineCode string, fetch Fetch) error {
	if _, err := papers.Word(address, lineCode); err != nil { // nothing in them that a shell reads in another way
		return problem(codeServer, err)
	}
	var script bytes.Buffer
	if _, err := fetch("unix-setup", &script); err != nil {
		return err
	}
	if at := papers.Local(lineCode); len(at) > 0 { // the script loads the program from there, or from the web address
		address = "https://" + at[0] + "," + address
	}
	line := "/bin/echo " + base64.StdEncoding.EncodeToString(script.Bytes()) + " | /usr/bin/base64 -D | /bin/sh -s -- " + address + " " + lineCode
	said, err := exec.Command("/usr/bin/osascript", "-e", `do shell script "`+line+`" with administrator privileges`).CombinedOutput()
	if err != nil {
		text := strings.TrimSpace(string(said))
		return installed(strings.Contains(text, "(-128)"), errors.New(text))
	}
	return nil
}
