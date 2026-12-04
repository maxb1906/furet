// Package scan parcourt les fichiers en lecture seule, calcule les
// empreintes en un passage et applique IOC et règles YARA.
package scan

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/maxb1906/furet/internal/ioc"
	"github.com/maxb1906/furet/internal/yara"
)

// Options du balayage.
type Options struct {
	IOC      *ioc.Set
	Rules    *yara.Rules
	MaxSize  int64 // octets ; plus grand : ignoré (compté)
	MaxDepth int   // 0 : illimité
	Workers  int
	Exclude  []string // préfixes de chemins exclus (minuscules)
	OnFile   func(n int64)
}

// Result est une correspondance sur un fichier.
type Result struct {
	Path   string       `json:"path"`
	Size   int64        `json:"size"`
	MD5    string       `json:"md5,omitempty"`
	SHA1   string       `json:"sha1,omitempty"`
	SHA256 string       `json:"sha256,omitempty"`
	IOC    []ioc.Hit    `json:"ioc,omitempty"`
	Yara   []yara.Match `json:"yara,omitempty"`
}

// Stats du balayage.
type Stats struct {
	Files      int64    `json:"files"`
	Bytes      int64    `json:"bytes"`
	TooLarge   int64    `json:"too_large"`
	Unreadable int64    `json:"unreadable"`
	Errors     []string `json:"errors,omitempty"`
	Partial    bool     `json:"partial,omitempty"`
}

// Hashes calcule MD5, SHA-1 et SHA-256 d'un flux en un passage.
func Hashes(r io.Reader) (md, s1, s256 string, n int64, err error) {
	a, b, c := md5.New(), sha1.New(), sha256.New()
	n, err = io.Copy(io.MultiWriter(a, b, c), r)
	return hex.EncodeToString(a.Sum(nil)), hex.EncodeToString(b.Sum(nil)), hex.EncodeToString(c.Sum(nil)), n, err
}

// File analyse un fichier ; nil si aucune correspondance. big indique que
// les règles YARA n'ont pas été appliquées (fichier trop grand).
func File(path string, o Options) (res *Result, size int64, big bool, err error) {
	res, size, big, err = file(path, o)
	return
}

func file(path string, o Options) (*Result, int64, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, 0, false, err
	}
	big := false
	res := &Result{Path: path, Size: st.Size()}
	var data []byte
	if o.Rules != nil && o.Rules.Supported() > 0 {
		if o.MaxSize > 0 && st.Size() > o.MaxSize {
			big = true
		} else if data, err = io.ReadAll(f); err != nil {
			return nil, 0, false, err
		}
	}
	if o.IOC != nil && o.IOC.Hashes() {
		var r io.Reader = f
		if data != nil {
			r = bytes.NewReader(data)
		}
		if res.MD5, res.SHA1, res.SHA256, _, err = Hashes(r); err != nil {
			return nil, 0, false, err
		}
	}
	if o.IOC != nil {
		res.IOC = o.IOC.Match(filepath.Base(path), res.MD5, res.SHA1, res.SHA256)
	}
	if data != nil {
		res.Yara = o.Rules.Scan(data)
	}
	if len(res.IOC) == 0 && len(res.Yara) == 0 {
		return nil, st.Size(), big, nil
	}
	return res, st.Size(), big, nil
}

// Run balaie les racines (fichiers ou dossiers) ; doublons ignorés.
func Run(ctx context.Context, roots []string, o Options) ([]Result, Stats) {
	if o.Workers <= 0 {
		o.Workers = 2
	}
	var st Stats
	var mu sync.Mutex
	var results []Result
	addErr := func(s string) {
		mu.Lock()
		if len(st.Errors) < 200 {
			st.Errors = append(st.Errors, s)
		}
		mu.Unlock()
	}
	paths := make(chan string, 256)
	var wg sync.WaitGroup
	for range o.Workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range paths {
				r, n, big, err := File(p, o)
				if big {
					atomic.AddInt64(&st.TooLarge, 1)
				}
				if err != nil {
					atomic.AddInt64(&st.Unreadable, 1)
					addErr(p + " : " + err.Error())
					continue
				}
				atomic.AddInt64(&st.Files, 1)
				atomic.AddInt64(&st.Bytes, n)
				if o.OnFile != nil {
					o.OnFile(atomic.LoadInt64(&st.Files))
				}
				if r != nil {
					mu.Lock()
					results = append(results, *r)
					mu.Unlock()
				}
			}
		}()
	}
	seen := map[string]bool{}
	excluded := func(p string) bool {
		lp := strings.ToLower(p)
		for _, e := range o.Exclude {
			if strings.HasPrefix(lp, e) {
				return true
			}
		}
		return false
	}
	send := func(p string) bool {
		if seen[p] {
			return true
		}
		seen[p] = true
		select {
		case paths <- p:
			return true
		case <-ctx.Done():
			return false
		}
	}
feed:
	for _, root := range roots {
		root = filepath.Clean(root)
		base := strings.Count(root, string(filepath.Separator))
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return filepath.SkipAll
			}
			if err != nil {
				atomic.AddInt64(&st.Unreadable, 1)
				addErr(p + " : " + err.Error())
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if excluded(p) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if o.MaxDepth > 0 && strings.Count(p, string(filepath.Separator))-base >= o.MaxDepth {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			if o.MaxSize > 0 && !(o.IOC != nil && o.IOC.Hashes()) {
				if info, err := d.Info(); err == nil && info.Size() > o.MaxSize {
					atomic.AddInt64(&st.TooLarge, 1)
					return nil
				}
			}
			if !send(p) {
				return filepath.SkipAll
			}
			return nil
		})
		if err != nil && !os.IsNotExist(err) {
			addErr(root + " : " + err.Error())
		}
		if ctx.Err() != nil {
			break feed
		}
	}
	close(paths)
	wg.Wait()
	st.Partial = ctx.Err() != nil
	return results, st
}
