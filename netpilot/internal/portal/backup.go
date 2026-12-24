package portal

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"netpilot/internal/db"
)

const maxBackupUploadBytes = 16 * 1024 * 1024

var allowedStoreFiles = map[string]os.FileMode{
	"config.json":                    0600,
	"users.json":                     0600,
	"devices.json":                   0600,
	"sessions.json":                  0600,
	"walled_garden.json":             0644,
	"profiles.json":                  0644,
	"vouchers.json":                  0600,
	"mac_cookies.json":               0600,
	"zones.json":                     0644,
	"accounting-outbox.json":         0600,
	"accounting-state.json":          0600,
	"accounting-txn.json":            0600,
	"accounting-txn.quarantine.json": 0600,
}

func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err := s.Store.Flush(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "flush store failed: " + err.Error()})
		return
	}
	dir := s.Store.Dir()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	now := time.Now().UTC()
	written := 0
	writeTarFile := func(name string, mode os.FileMode, b []byte) error {
		hdr := &tar.Header{
			Name:    name,
			Mode:    int64(mode),
			Size:    int64(len(b)),
			ModTime: now,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(b); err != nil {
			return err
		}
		written++
		return nil
	}

	outboxFiles := []string{"accounting-txn.quarantine.json", "accounting-txn.json", "accounting-outbox.json", "accounting-state.json"}
	isOutboxFile := func(name string) bool {
		for _, n := range outboxFiles {
			if name == n {
				return true
			}
		}
		return false
	}

	for name, mode := range allowedStoreFiles {
		if isOutboxFile(name) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		if err := writeTarFile(name, mode, b); err != nil {
			_ = tw.Close()
			_ = gw.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}

	// Capture accounting journal, queue, and state together under the Outbox directory lock
	// so backups never contain mismatched transaction generations.
	acctSnapshot := map[string][]byte{}
	if err := db.WithDirLock(dir, ".accounting-outbox.lock", func() error {
		for _, name := range outboxFiles {
			b, rErr := os.ReadFile(filepath.Join(dir, name))
			if rErr != nil {
				if errors.Is(rErr, os.ErrNotExist) {
					continue
				}
				return rErr
			}
			acctSnapshot[name] = b
		}
		return nil
	}); err != nil {
		_ = tw.Close()
		_ = gw.Close()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "snapshot accounting outbox failed: " + err.Error()})
		return
	}
	if _, quarantined := acctSnapshot["accounting-txn.quarantine.json"]; quarantined {
		_ = tw.Close()
		_ = gw.Close()
		writeJSON(w, http.StatusConflict, map[string]string{
			"error": "accounting outbox is quarantined due to a corrupt or invalid transaction journal; refusing to export stale queue/state as a healthy backup",
		})
		return
	}
	for _, name := range outboxFiles {
		b, ok := acctSnapshot[name]
		if !ok {
			continue
		}
		if err := writeTarFile(name, allowedStoreFiles[name], b); err != nil {
			_ = tw.Close()
			_ = gw.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}
	_ = tw.Close()
	_ = gw.Close()
	if written == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no store files found"})
		return
	}
	fname := fmt.Sprintf("netpilot-backup-%s.tar.gz", now.Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) handleRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBackupUploadBytes)

	var raw []byte
	var err error
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err = r.ParseMultipartForm(maxBackupUploadBytes); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid multipart upload: " + err.Error()})
			return
		}
		f, _, fErr := r.FormFile("file")
		if fErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing 'file' form field"})
			return
		}
		defer f.Close()
		raw, err = io.ReadAll(io.LimitReader(f, maxBackupUploadBytes+1))
	} else {
		raw, err = io.ReadAll(io.LimitReader(r.Body, maxBackupUploadBytes+1))
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read upload failed: " + err.Error()})
		return
	}
	if len(raw) > maxBackupUploadBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "backup archive exceeds 16 MB limit"})
		return
	}

	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid gzip archive: " + err.Error()})
		return
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	validated := map[string][]byte{}
	for {
		hdr, tErr := tr.Next()
		if tErr == io.EOF {
			break
		}
		if tErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid tar archive: " + tErr.Error()})
			return
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported tar entry type in backup"})
			return
		}
		cleanName := strings.TrimPrefix(strings.TrimPrefix(hdr.Name, "./"), "/")
		if strings.Contains(cleanName, "/") || strings.Contains(cleanName, `\`) || strings.Contains(cleanName, "..") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid entry path in backup: " + hdr.Name})
			return
		}
		if _, ok := allowedStoreFiles[cleanName]; !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unexpected file in backup: " + cleanName})
			return
		}
		data, rErr := io.ReadAll(io.LimitReader(tr, maxBackupUploadBytes))
		if rErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed reading " + cleanName})
			return
		}
		if !json.Valid(data) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON in " + cleanName})
			return
		}
		validated[cleanName] = data
	}
	if len(validated) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "backup archive contained no NetPilot store JSON files"})
		return
	}

	dir := s.Store.Dir()
	restored := make([]string, 0, len(validated))
	for name, data := range validated {
		mode := allowedStoreFiles[name]
		tmp, err := os.CreateTemp(dir, "."+name+".restore.*")
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		tmpName := tmp.Name()
		if _, err := tmp.Write(data); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		_ = tmp.Chmod(mode)
		_ = tmp.Sync()
		_ = tmp.Close()
		if err := os.Rename(tmpName, filepath.Join(dir, name)); err != nil {
			_ = os.Remove(tmpName)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		restored = append(restored, name)
	}
	if err := s.Store.Reload(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "reload store failed: " + err.Error()})
		return
	}
	s.recordEvent("info", "backup", fmt.Sprintf("Restored %d store file(s): %s", len(restored), strings.Join(restored, ", ")))
	writeJSON(w, http.StatusOK, map[string]any{"restored": restored, "count": len(restored)})
}
