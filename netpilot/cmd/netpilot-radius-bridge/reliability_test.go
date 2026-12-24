package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"netpilot/internal/db"
)

func TestWizardPackageFailureLifecycle(t *testing.T) {
	t.Run("failure_before_any_install_reports_no_side_effects", func(t *testing.T) {
		radDir := t.TempDir()
		userClients := "client custom_ap {\n\tipaddr = 198.18.10.5\n\tsecret = ap-placeholder\n}\n"
		if err := os.WriteFile(filepath.Join(radDir, "clients.conf"), []byte(userClients), 0640); err != nil {
			t.Fatal(err)
		}
		var cmds []string
		rep := RunWizard(WizardOptions{
			RadDir:         radDir,
			Backend:        "files",
			InstallMissing: true,
			Apply:          true,
			Secret:         "strong-test-secret-1001",
			LookPathFn:     func(string) (string, error) { return "", errors.New("not found") },
			ExecFn: func(name string, args ...string) ([]byte, error) {
				cmds = append(cmds, name+" "+strings.Join(args, " "))
				if len(args) > 0 && args[0] == "update" {
					return []byte("index fetch failed"), errors.New("exit 1")
				}
				return []byte("package not found"), errors.New("exit 1")
			},
		})
		if rep.Success || rep.ConfigFixed {
			t.Fatalf("expected failure, got %+v", rep)
		}
		if rep.PackageStatus != "failed_no_side_effects" {
			t.Fatalf("PackageStatus = %q, want failed_no_side_effects", rep.PackageStatus)
		}
		// Ensure package-update failure was recorded, not silently ignored.
		foundUpdateFail := false
		for _, j := range rep.Journal {
			if j.Step == "package-update" && j.Status == "failed" {
				foundUpdateFail = true
			}
			if strings.Contains(j.Target, "del") || strings.Contains(j.Target, "remove") {
				t.Fatalf("unexpected auto-uninstall journal entry: %+v", j)
			}
		}
		if !foundUpdateFail {
			t.Fatalf("expected package-update failure recorded in journal: %+v", rep.Journal)
		}
		// Original user file must remain byte-for-byte intact.
		got, err := os.ReadFile(filepath.Join(radDir, "clients.conf"))
		if err != nil || string(got) != userClients {
			t.Fatalf("clients.conf changed: err=%v got=%q", err, string(got))
		}
		for _, c := range cmds {
			if strings.Contains(c, " del ") || strings.Contains(c, " remove ") {
				t.Fatalf("wizard must never auto-uninstall packages: %s", c)
			}
		}
	})

	t.Run("partial_install_creating_defaults_preserves_defaults_and_blocks_full_rollback", func(t *testing.T) {
		radDir := t.TempDir()
		userClients := "client user_ap {\n\tipaddr = 198.18.10.9\n\tsecret = ap-placeholder\n}\n"
		if err := os.WriteFile(filepath.Join(radDir, "clients.conf"), []byte(userClients), 0640); err != nil {
			t.Fatal(err)
		}
		dictDefault := "# package default dictionary\n"
		siteDefault := "# package default site\n"
		authDefault := "# package default authorize\n"

		rep := RunWizard(WizardOptions{
			RadDir:         radDir,
			Backend:        "files",
			InstallMissing: true,
			Apply:          true,
			Secret:         "strong-test-secret-1002",
			LookPathFn:     func(string) (string, error) { return "", errors.New("not found") },
			ExecFn: func(name string, args ...string) ([]byte, error) {
				if len(args) > 0 && args[0] == "update" {
					return []byte("ok"), nil
				}
				// Simulate partial install creating FreeRADIUS defaults then failing.
				_ = os.MkdirAll(filepath.Join(radDir, "sites-enabled"), 0755)
				_ = os.MkdirAll(filepath.Join(radDir, "mods-config", "files"), 0755)
				_ = os.WriteFile(filepath.Join(radDir, "dictionary"), []byte(dictDefault), 0644)
				_ = os.WriteFile(filepath.Join(radDir, "sites-enabled", "default"), []byte(siteDefault), 0640)
				_ = os.WriteFile(filepath.Join(radDir, "mods-config", "files", "authorize"), []byte(authDefault), 0640)
				return []byte("post-install script failed"), errors.New("exit 1")
			},
		})
		if rep.Success || rep.FullRollback || rep.RolledBack {
			t.Fatalf("expected non-full rollback on partial install failure, got %+v", rep)
		}
		if rep.PackageStatus != "partial" {
			t.Fatalf("PackageStatus = %q, want partial", rep.PackageStatus)
		}
		if len(rep.IrreversibleOps) == 0 || len(rep.UncertainOps) == 0 {
			t.Fatalf("expected irreversible and uncertain ops recorded: irrev=%v uncertain=%v", rep.IrreversibleOps, rep.UncertainOps)
		}
		// User file preserved.
		if got, _ := os.ReadFile(filepath.Join(radDir, "clients.conf")); string(got) != userClients {
			t.Fatalf("user clients.conf lost: %q", string(got))
		}
		// Package-created defaults preserved (NOT deleted).
		for p, want := range map[string]string{
			filepath.Join(radDir, "dictionary"):                       dictDefault,
			filepath.Join(radDir, "sites-enabled", "default"):         siteDefault,
			filepath.Join(radDir, "mods-config", "files", "authorize"): authDefault,
		} {
			got, err := os.ReadFile(p)
			if err != nil || string(got) != want {
				t.Fatalf("package-created default %s lost or modified: err=%v got=%q", p, err, string(got))
			}
		}
	})

	t.Run("partial_install_subset_of_packages_reported_as_partial", func(t *testing.T) {
		radDir := t.TempDir()
		papInstalled := false
		rep := RunWizard(WizardOptions{
			RadDir:         radDir,
			Backend:        "files",
			InstallMissing: true,
			Apply:          true,
			Secret:         "strong-test-secret-1003",
			LookPathFn: func(file string) (string, error) {
				if file == "radiusd" && papInstalled {
					return "/usr/sbin/radiusd", nil
				}
				return "", errors.New("not found")
			},
			ExecFn: func(name string, args ...string) ([]byte, error) {
				if len(args) > 0 && args[0] == "update" {
					return []byte("ok"), nil
				}
				// Simulate freeradius3 installed before freeradius3-mod-files failed.
				papInstalled = true
				return []byte("failed installing freeradius3-mod-files"), errors.New("exit 1")
			},
		})
		if rep.Success || rep.FullRollback || rep.RolledBack || rep.PackageStatus != "partial" {
			t.Fatalf("expected partial package status and FullRollback=false, got %+v", rep)
		}
	})

	t.Run("post_install_snapshot_failure_preserves_files_and_marks_unknown", func(t *testing.T) {
		radDir := t.TempDir()
		var symlinkErr error
		rep := RunWizard(WizardOptions{
			RadDir:         radDir,
			Backend:        "files",
			InstallMissing: true,
			Apply:          true,
			Secret:         "strong-test-secret-1004",
			LookPathFn:     func(string) (string, error) { return "", errors.New("not found") },
			ExecFn: func(name string, args ...string) ([]byte, error) {
				if len(args) > 0 && args[0] == "update" {
					return []byte("ok"), nil
				}
				// Create a dangling symlink at dictionary so post-install snapshot fails!
				if err := os.Symlink(filepath.Join(radDir, "does-not-exist"), filepath.Join(radDir, "dictionary")); err != nil {
					symlinkErr = err
				}
				return []byte("pkg failed mid-way"), errors.New("exit 1")
			},
		})
		if symlinkErr != nil {
			t.Skipf("symlinks unavailable on this platform/user: %v", symlinkErr)
		}
		if rep.Success || rep.FullRollback || rep.RolledBack {
			t.Fatalf("expected FullRollback=false when post-install snapshot fails, got %+v", rep)
		}
		if rep.PackageStatus != "unknown" {
			t.Fatalf("PackageStatus = %q, want unknown", rep.PackageStatus)
		}
		// Dangling symlink must NOT have been deleted because post-install snapshot failed.
		if _, err := os.Lstat(filepath.Join(radDir, "dictionary")); err != nil {
			t.Fatalf("expected dictionary preserved after post-install snapshot failure: %v", err)
		}
	})

	t.Run("restore_failure_reports_incomplete_rollback", func(t *testing.T) {
		radDir := t.TempDir()
		var symlinkErr error
		orig := "client orig_ap {\n\tipaddr = 198.18.10.2\n\tsecret = ap-placeholder\n}\n"
		clientsPath := filepath.Join(radDir, "clients.conf")
		if err := os.WriteFile(clientsPath, []byte(orig), 0640); err != nil {
			t.Fatal(err)
		}
		rep := RunWizard(WizardOptions{
			RadDir:  radDir,
			Backend: "files",
			Apply:   true,
			Secret:  "strong-test-secret-1005",
			LookPathFn: func(file string) (string, error) {
				if file == "radiusd" {
					return "/usr/sbin/radiusd", nil
				}
				return "", errors.New("not found")
			},
			ExecFn: func(name string, args ...string) ([]byte, error) {
				// Replace clients.conf with an unexpected symlink before validation fails.
				_ = os.Remove(clientsPath)
				if err := os.Symlink(filepath.Join(radDir, "elsewhere"), clientsPath); err != nil {
					symlinkErr = err
				}
				return []byte("syntax error"), errors.New("exit 1")
			},
		})
		if symlinkErr != nil {
			t.Skipf("symlinks unavailable on this platform/user: %v", symlinkErr)
		}
		if rep.FilesRolledBack || rep.FullRollback || rep.RolledBack {
			t.Fatalf("expected incomplete rollback when regular file became symlink, got %+v", rep)
		}
	})
}

func TestBuildSQLArgsFailFast(t *testing.T) {
	sqArgs, _, err := buildSQLArgs("sqlite", "sqlite3", "/tmp/test.db", "", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(sqArgs, " ")
	if !strings.Contains(joined, "-bail") || !strings.Contains(joined, "-batch") {
		t.Fatalf("sqlite args missing -bail/-batch: %v", sqArgs)
	}

	pgArgs, pgHint, err := buildSQLArgs("postgresql", "psql", "radius", "198.18.0.10", 5432, "rad")
	if err != nil {
		t.Fatal(err)
	}
	pgJoined := strings.Join(pgArgs, " ")
	if !strings.Contains(pgJoined, "ON_ERROR_STOP=1") || !strings.Contains(pgJoined, "-X") || !strings.Contains(pgJoined, "-w") || pgHint != "PGPASSWORD" {
		t.Fatalf("postgresql args missing strict flags: %v hint=%q", pgArgs, pgHint)
	}

	myArgs, myHint, err := buildSQLArgs("mysql", "mariadb", "radius", "198.18.0.11", 3306, "rad")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range myArgs {
		if a == "-f" || a == "--force" {
			t.Fatalf("mysql args must never include force/continue-on-error flag: %v", myArgs)
		}
	}
	if !strings.Contains(strings.Join(myArgs, " "), "--batch") || myHint != "MYSQL_PWD" {
		t.Fatalf("mysql args missing --batch: %v hint=%q", myArgs, myHint)
	}
}

func TestSQLImportOutcomeClassificationAndEngineCheck(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Create dummy sqlite3/mariadb binaries on PATH? Easier to test with temp PATH fake script only on Unix;
		// on Windows we can still test inspectMySQLTableEngines directly!
		t.Run("mysql_non_transactional_engine_rejected", func(t *testing.T) {
			opts := WizardOptions{
				Backend: "mysql",
				DBName:  "radius",
				ExecFn: func(name string, args ...string) ([]byte, error) {
					return []byte("radcheck\tMyISAM\nradreply\tInnoDB\n"), nil
				},
			}
			eng, err := inspectMySQLTableEngines(opts, "mariadb")
			if err == nil || eng != "MYISAM" {
				t.Fatalf("expected MyISAM refusal, got eng=%q err=%v", eng, err)
			}
		})
		t.Run("mysql_engine_lookup_error_fails_closed", func(t *testing.T) {
			opts := WizardOptions{
				Backend: "mysql",
				DBName:  "radius",
				ExecFn: func(name string, args ...string) ([]byte, error) {
					return []byte("access denied"), errors.New("exit 1")
				},
			}
			if _, err := inspectMySQLTableEngines(opts, "mariadb"); err == nil {
				t.Fatal("expected engine check failure to fail closed")
			}
		})
		return
	}

	// On Linux/Unix, place a stub sqlite3 executable on PATH so applyWizardSQLUsers runs deterministically.
	fakeBin := t.TempDir()
	stub := filepath.Join(fakeBin, "sqlite3")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	dbFile := filepath.Join(t.TempDir(), "radius.db")
	if err := os.WriteFile(dbFile, []byte("stub"), 0600); err != nil {
		t.Fatal(err)
	}
	users := []db.User{{Username: "alice", Password: "pw1", Enabled: true}}

	t.Run("confirmed_rollback_when_pre_post_hashes_match", func(t *testing.T) {
		opts := WizardOptions{
			Backend:        "sqlite",
			DBName:         dbFile,
			ImportUsersSQL: true,
			Users:          users,
			ExecFn: func(name string, args ...string) ([]byte, error) {
				return []byte("existing\tReply-Message\t:=\tKeep\n"), nil
			},
			ExecStdinFn: func(name string, args []string, stdin string) ([]byte, error) {
				return []byte("Error: constraint failed"), errors.New("exit 1")
			},
		}
		res := applyWizardSQLUsers(opts)
		if res.Outcome != "confirmed_rollback" || res.Err == nil {
			t.Fatalf("expected confirmed_rollback, got %+v", res)
		}
	})

	t.Run("partial_when_post_failure_hash_differs", func(t *testing.T) {
		afterExec := false
		opts := WizardOptions{
			Backend:        "sqlite",
			DBName:         dbFile,
			ImportUsersSQL: true,
			Users:          users,
			ExecFn: func(name string, args ...string) ([]byte, error) {
				if !afterExec {
					return []byte("existing\tReply-Message\t:=\tKeep\n"), nil
				}
				return []byte("existing\tReply-Message\t:=\tKeep\nalice\tCleartext-Password\t:=\tpw1\n"), nil
			},
			ExecStdinFn: func(name string, args []string, stdin string) ([]byte, error) {
				afterExec = true
				return []byte("Error: mid-script failure"), errors.New("exit 1")
			},
		}
		res := applyWizardSQLUsers(opts)
		if res.Outcome != "partial" || res.Err == nil {
			t.Fatalf("expected partial, got %+v", res)
		}
	})

	t.Run("unknown_when_post_failure_verification_fails", func(t *testing.T) {
		afterExec := false
		opts := WizardOptions{
			Backend:        "sqlite",
			DBName:         dbFile,
			ImportUsersSQL: true,
			Users:          users,
			ExecFn: func(name string, args ...string) ([]byte, error) {
				if !afterExec {
					return []byte("existing\tReply-Message\t:=\tKeep\n"), nil
				}
				return []byte("connection lost"), errors.New("exit 1")
			},
			ExecStdinFn: func(name string, args []string, stdin string) ([]byte, error) {
				afterExec = true
				return []byte("Error: server crashed"), errors.New("exit 1")
			},
		}
		res := applyWizardSQLUsers(opts)
		if res.Outcome != "unknown" || res.Err == nil {
			t.Fatalf("expected unknown, got %+v", res)
		}
	})
}

func TestSymlinkPreservationAndRollback(t *testing.T) {
	radDir := t.TempDir()
	availDir := filepath.Join(radDir, "sites-available")
	enabledDir := filepath.Join(radDir, "sites-enabled")
	_ = os.MkdirAll(availDir, 0755)
	_ = os.MkdirAll(enabledDir, 0755)
	_ = os.MkdirAll(filepath.Join(radDir, "mods-config", "files"), 0755)

	t.Run("customized_symlink_target_untouched", func(t *testing.T) {
		targetPath := filepath.Join(availDir, "default-custom")
		linkPath := filepath.Join(enabledDir, "default")
		customContent := "server default {\n\t# admin customized\n}\n"
		if err := os.WriteFile(targetPath, []byte(customContent), 0640); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("..", "sites-available", "default-custom"), linkPath); err != nil {
			t.Skipf("symlinks unavailable on this platform/user: %v", err)
		}
		rep := RunWizard(WizardOptions{
			RadDir:     radDir,
			Backend:    "files",
			Apply:      true,
			Secret:     "strong-test-secret-1010",
			LookPathFn: func(string) (string, error) { return "", errors.New("not found") },
		})
		if !rep.Success {
			t.Fatalf("wizard failed: %+v", rep.Messages)
		}
		lfi, err := os.Lstat(linkPath)
		if err != nil || lfi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("sites-enabled/default must remain a symlink! err=%v mode=%v", err, lfi.Mode())
		}
		got, _ := os.ReadFile(targetPath)
		if string(got) != customContent {
			t.Fatalf("customized symlink target modified: %q", string(got))
		}
	})

	t.Run("owned_symlink_target_updated_and_restored_without_replacing_symlink", func(t *testing.T) {
		d := t.TempDir()
		ad := filepath.Join(d, "sites-available")
		ed := filepath.Join(d, "sites-enabled")
		_ = os.MkdirAll(ad, 0755)
		_ = os.MkdirAll(ed, 0755)
		targetPath := filepath.Join(ad, "default")
		linkPath := filepath.Join(ed, "default")
		origContent := siteHeader + "\nserver default {\n\t# original managed\n}\n"
		if err := os.WriteFile(targetPath, []byte(origContent), 0640); err != nil {
			t.Fatal(err)
		}
		relTarget := filepath.Join("..", "sites-available", "default")
		if err := os.Symlink(relTarget, linkPath); err != nil {
			t.Skipf("symlinks unavailable on this platform/user: %v", err)
		}
		rep := RunWizard(WizardOptions{
			RadDir:  d,
			Backend: "files",
			Apply:   true,
			Secret:  "strong-test-secret-1011",
			LookPathFn: func(file string) (string, error) {
				if file == "radiusd" {
					return "/usr/sbin/radiusd", nil
				}
				return "", errors.New("not found")
			},
			ExecFn: func(name string, args ...string) ([]byte, error) {
				return []byte("validation failed"), errors.New("exit 1")
			},
		})
		if rep.Success || !rep.FilesRolledBack || !rep.FullRollback {
			t.Fatalf("expected full rollback after validation failure, got %+v", rep)
		}
		lfi, err := os.Lstat(linkPath)
		if err != nil || lfi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("symlink replaced with non-symlink: err=%v", err)
		}
		gotTarget, _ := os.Readlink(linkPath)
		if gotTarget != relTarget {
			t.Fatalf("symlink target changed: got %q want %q", gotTarget, relTarget)
		}
		gotBytes, _ := os.ReadFile(targetPath)
		if !bytes.Equal(gotBytes, []byte(origContent)) {
			t.Fatalf("symlink target content not restored: %q", string(gotBytes))
		}
	})

	t.Run("dangling_symlink_fails_closed", func(t *testing.T) {
		d := t.TempDir()
		if err := os.Symlink(filepath.Join(d, "missing-target"), filepath.Join(d, "clients.conf")); err != nil {
			t.Skipf("symlinks unavailable on this platform/user: %v", err)
		}
		if _, err := readTargetWithMeta(filepath.Join(d, "clients.conf")); err == nil {
			t.Fatal("expected dangling symlink to fail closed")
		}
	})
}

func TestFilePermissionsPreservedOnAtomicWrite(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits verified on Linux")
	}
	d := t.TempDir()
	p := filepath.Join(d, "clients.conf")
	if err := os.WriteFile(p, []byte("initial\n"), 0640); err != nil {
		t.Fatal(err)
	}
	obj, err := readTargetWithMeta(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFileMeta(p, []byte("updated\n"), obj.meta); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0640 {
		t.Fatalf("permission bits lost: got %#o want 0640", fi.Mode().Perm())
	}
}
