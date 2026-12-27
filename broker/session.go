package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var sessionUUID = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
var errSession = errors.New("no matching live agent session")

// Inspect /proc as the agent user. The root broker needs neither ptrace
// privileges nor access to the user's transcripts or process environments.
func sessionForChild(a agentIdentity, child int, entering bool) (string, error) {
	u, err := user.LookupId(strconv.Itoa(a.UID))
	if err != nil {
		return "", err
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil || gid == 0 {
		return "", errSession
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// Re-exec the same installed verifier under the peer's UID.
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "session", a.Name, strconv.Itoa(a.PID), strconv.Itoa(child), strconv.FormatBool(entering))
	cmd.Dir = "/"
	cmd.Env = []string{"LANG=C.UTF-8"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(a.UID), Gid: uint32(gid)}, Pdeathsig: syscall.SIGKILL}
	output, err := cmd.Output()
	if err != nil || !sessionUUID.Match(output) {
		return "", errSession
	}
	return string(output), nil
}

func credentialSession(args []string) error {
	if os.Geteuid() == 0 {
		return errSession
	}
	pid, e1 := strconv.Atoi(args[1])
	child, e2 := strconv.Atoi(args[2])
	if e1 != nil || e2 != nil || pid <= 1 || child <= 1 {
		return errSession
	}
	proc := "/proc/" + strconv.Itoa(child)
	b, err := os.ReadFile(proc + "/stat")
	if err != nil {
		return errSession
	}
	_, ppid, _, err := parseProcessStat(string(b))
	if err != nil || ppid != pid {
		return errSession
	}
	// Inspect the first child spawned by the harness, not an inner command
	// that may have changed its environment or passed flags through a shell.
	env, err := os.ReadFile(proc + "/environ")
	if err != nil {
		return errSession
	}
	defer clear(env)
	id, err := activeSession(args[0], "/proc/"+strconv.Itoa(pid)+"/fd", env, args[3] != "false")
	if err != nil {
		return errSession
	}
	_, err = fmt.Print(id)
	return err
}

func activeSession(name, dir string, env []byte, entering bool) (string, error) {
	var path, id, call string
	for _, kv := range bytes.Split(env, []byte{0}) {
		k, v, _ := bytes.Cut(kv, []byte{'='})
		switch string(k) {
		case "PI_TOOL_CALL_ID":
			call = string(v)
		case "PI_SESSION_FILE":
			if name != "codex" {
				path = string(v)
			}
		case "PI_SESSION_ID":
			if name != "codex" {
				id = string(v)
			}
		case "CODEX_THREAD_ID":
			if name == "codex" {
				id = string(v)
			}
		}
	}
	if name != "codex" && (!filepath.IsAbs(path) || !sessionUUID.MatchString(id)) {
		return "", errSession
	}
	if name == "codex" && id != "" && !sessionUUID.MatchString(id) {
		return "", errSession
	}
	fds, err := os.ReadDir(dir)
	if err != nil {
		return "", errSession
	}
	var found string
	for _, fd := range fds {
		link := filepath.Join(dir, fd.Name())
		file, err := os.Readlink(link)
		if err != nil || !strings.HasSuffix(file, ".jsonl") {
			continue
		}
		if name == "codex" {
			if !strings.HasPrefix(filepath.Base(file), "rollout-") {
				continue
			}
		} else if file != path {
			continue
		}
		// Never open paths from caller input. Read only the already-open
		// regular journal's session header through the harness descriptor.
		st, err := os.Stat(link)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		f, err := os.OpenFile(link, os.O_RDONLY|unix.O_NONBLOCK, 0)
		if err != nil {
			continue
		}
		got, err := sessionHeader(f)
		if err == nil && entering && name == "omp" && !pendingCall(f, call) {
			err = errSession
		}
		f.Close()
		if err != nil || (id != "" && got != id) {
			continue
		}
		if found != "" && found != got {
			return "", errSession
		}
		found = got
	}
	if found == "" {
		return "", errSession
	}
	return found, nil
}

// A sibling can share the harness and its open journals. A session name is
// insufficient: the launching tool call must still be pending in that journal.
// Read only a bounded tail; when the current call can't be verified, deny.
func pendingCall(f *os.File, call string) bool {
	if call == "" || len(call) > 512 {
		return false
	}
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return false
	}
	const limit = 4 << 20
	start := max(int64(0), size-limit)
	sc := bufio.NewScanner(io.NewSectionReader(f, start, size-start))
	sc.Buffer(nil, limit)
	if start > 0 {
		sc.Scan()
	}
	id := []byte(call)
	pending := false
	for sc.Scan() {
		if !bytes.Contains(sc.Bytes(), id) {
			continue
		}
		var row struct {
			Type    string
			Message struct {
				Role, ToolCallID string
				Content          json.RawMessage
			}
		}
		if json.Unmarshal(sc.Bytes(), &row) != nil {
			return false
		}
		if row.Type != "message" {
			continue
		}
		switch row.Message.Role {
		case "assistant":
			var calls []struct{ Type, ID string }
			if json.Unmarshal(row.Message.Content, &calls) != nil {
				continue
			}
			for _, c := range calls {
				if c.Type == "toolCall" && c.ID == call {
					pending = true
				}
			}
		case "toolResult":
			if row.Message.ToolCallID == call {
				return false
			}
		}
	}
	return pending && sc.Err() == nil
}

func sessionHeader(r io.Reader) (string, error) {
	sc := bufio.NewScanner(io.LimitReader(r, 128<<10))
	sc.Buffer(nil, 128<<10)
	for i := 0; i < 2 && sc.Scan(); i++ {
		var row struct {
			Type, ID string
			Payload  struct{ ID string }
		}
		if json.Unmarshal(sc.Bytes(), &row) != nil {
			break
		}
		if i == 0 && row.Type == "title" {
			continue
		}
		if row.Type == "session_meta" && sessionUUID.MatchString(row.Payload.ID) {
			return row.Payload.ID, nil
		}
		if row.Type == "session" && sessionUUID.MatchString(row.ID) {
			return row.ID, nil
		}
		break
	}
	return "", errSession
}
