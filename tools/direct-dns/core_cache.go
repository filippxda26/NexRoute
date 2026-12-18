package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/syslog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const coreSetPollInterval = 5 * time.Second
const coreSetRetryInterval = 30 * time.Second

// Match sing-box-forkop experimental/cachefile/rule_set_file.go exactly.
// A nonempty cache_id is prefixed by a NUL in the core.
func coreRuleSetPath(cfg object, tag string) string {
	experimental, _ := cfg["experimental"].(map[string]any)
	cache, _ := experimental["cache_file"].(map[string]any)
	if cache["enabled"] != true || tag == "" {
		return ""
	}
	path := str(cache["path"])
	if !filepath.IsAbs(path) {
		// Do not guess the core working directory.
		return ""
	}
	id := str(cache["cache_id"])
	if id != "" {
		id = "\x00" + id
	}
	var name strings.Builder
	for _, c := range tag {
		if name.Len() >= 64 {
			break
		}
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' {
			name.WriteRune(c)
		} else {
			name.WriteByte('_')
		}
	}
	return filepath.Join(path+".rule-sets", name.String()+"-"+hash([]byte(id+"\x00"+tag))[:8])
}

func readSetBytes(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxSetSize+1))
	if err == nil && len(b) > maxSetSize {
		err = errors.New("rule-set too large")
	}
	return b, err
}

// Decode the exact bytes read from one inode, rather than passing a changing
// provider file to a subprocess. Never modify the core's cache.
func decodeSet(ctx context.Context, cache string, b []byte) ([]byte, error) {
	if json.Valid(b) {
		return b, nil
	}
	if !bytes.HasPrefix(b, []byte("SRS")) {
		return nil, errors.New("unsupported rule-set encoding")
	}
	dir, err := os.MkdirTemp(cache, "decode-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	input, output := filepath.Join(dir, "source.srs"), filepath.Join(dir, "source.json")
	if err = os.WriteFile(input, b, 0600); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, "sing-box", "rule-set", "decompile", "-o", output, input)
	if err = cmd.Run(); err != nil {
		return nil, fmt.Errorf("SRS decompile: %w", err)
	}
	f, err := os.Open(output)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readSetBytes(f)
}

func readCoreDomains(ctx context.Context, cache string, b []byte) (domains, error) {
	decoded, err := decodeSet(ctx, cache, b)
	if err != nil {
		return domains{}, err
	}
	f, err := os.CreateTemp(cache, "validated-*.json")
	if err != nil {
		return domains{}, err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(decoded)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return domains{}, err
	}
	return loadSnapshot(f.Name())
}

type coreSetState struct {
	info   os.FileInfo
	digest string
	data   domains
	valid  bool
	retryAt time.Time
}

// A failed remote HTTP update does not replace the core's cache file. Keep its
// last good compiled domains. If a newly published file cannot be represented
// by this relay (e.g. logical constraints), delegate matching to the core
// instead of applying obsolete Direct exceptions.
func (p *policy) refreshCoreSets(ctx context.Context, cache string, states map[string]coreSetState) error {
	changed := false
	for tag, path := range p.plan.CoreSets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		old := states[tag]
		f, err := os.Open(path)
		if err != nil {
			// The core may not have loaded its first copy yet, or may still
			// have the previously loaded rule set in memory.
			continue
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			f.Close()
			continue
		}
		if old.info != nil && os.SameFile(info, old.info) && info.Size() == old.info.Size() && info.ModTime().Equal(old.info.ModTime()) && (old.valid || time.Now().Before(old.retryAt)) {
			f.Close()
			continue
		}
		b, err := readSetBytes(f)
		f.Close()
		if err != nil {
			states[tag] = coreSetState{info: info, retryAt: time.Now().Add(coreSetRetryInterval)}
			changed = true
			log.Printf("rule set %s stays in core: %v", tag, err)
			continue
		}
		digest := hash(b)
		if old.valid && old.info != nil && old.digest == digest {
			old.info = info
			states[tag] = old
			continue
		}
		decodeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		d, err := readCoreDomains(decodeCtx, cache, b)
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		states[tag] = coreSetState{info: info, digest: digest, data: d, valid: err == nil}
		changed = true
		if err != nil {
			state := states[tag]
			state.retryAt = time.Now().Add(coreSetRetryInterval)
			states[tag] = state
			log.Printf("rule set %s stays in core: %v", tag, err)
		} else {
			relayLog(syslog.LOG_INFO, "rule set %s loaded from core cache", tag)
		}
	}
	if !changed {
		return nil
	}
	sets := make(map[string]domains, len(states))
	for tag, state := range states {
		if state.valid {
			sets[tag] = state.data
		}
	}
	rules, err := compilePolicyRules(p.plan, sets)
	if err != nil {
		return err
	}
	p.rulesMu.Lock()
	p.rules = rules
	p.rulesMu.Unlock()
	return nil
}

func (p *policy) watchCoreSets(ctx context.Context, cache string) {
	states := make(map[string]coreSetState)
	ticker := time.NewTicker(coreSetPollInterval)
	defer ticker.Stop()
	for {
		if err := p.refreshCoreSets(ctx, cache, states); err != nil && ctx.Err() == nil {
			log.Printf("core rule-set refresh: %v", err)
			// Retry from a clean state if compilation failed.
			states = make(map[string]coreSetState)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
