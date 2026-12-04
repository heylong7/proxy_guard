package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"proxy-guard/internal/app"
	"proxy-guard/internal/backup"
	"proxy-guard/internal/config"
	"proxy-guard/internal/singbox"
	"proxy-guard/internal/store"
	"proxy-guard/internal/sys"
)

const defaultConfigPath = "/etc/proxy-guard/config.yaml"

type Deps struct {
	Stdout   io.Writer
	Stderr   io.Writer
	Runner   sys.CommandRunner
	LookPath func(string) (string, error)
}

func Run(ctx context.Context, args []string, deps Deps) error {
	if deps.Stdout == nil {
		deps.Stdout = io.Discard
	}
	if deps.Stderr == nil {
		deps.Stderr = io.Discard
	}
	if deps.Runner == nil {
		deps.Runner = sys.ExecRunner{}
	}
	if deps.LookPath == nil {
		deps.LookPath = exec.LookPath
	}

	if len(args) == 0 {
		return errors.New("usage: proxy-guard <run|preflight|gen-config|verify-config|backup> [-c config.yaml]")
	}

	switch args[0] {
	case "run":
		return runDaemon(ctx, args[1:], deps)
	case "preflight":
		return runPreflight(ctx, args[1:], deps)
	case "gen-config":
		return runGenConfig(args[1:], deps)
	case "verify-config":
		return runVerifyConfig(ctx, args[1:], deps)
	case "backup":
		return runBackup(ctx, args[1:], deps)
	default:
		return fmt.Errorf("unknown subcommand %q (supported: run, preflight, gen-config, verify-config, backup)", args[0])
	}
}

func loadConfigFromArgs(name string, args []string, stderr io.Writer) (*config.Config, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("c", defaultConfigPath, "path to proxy-guard config.yaml")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	return config.LoadFile(*cfgPath)
}

func runDaemon(ctx context.Context, args []string, deps Deps) error {
	cfg, err := loadConfigFromArgs("run", args, deps.Stderr)
	if err != nil {
		return err
	}
	sigCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	rt, err := app.NewRuntime(cfg, app.Options{
		Runner: deps.Runner,
		OnStartup: func(reason store.ExitReason) {
			fmt.Fprintf(deps.Stdout, "proxy-guard started (previous exit: %s)\n", reason)
		},
		OnDataSourceAlert: func(msg string) {
			fmt.Fprintf(deps.Stderr, "alert: %s\n", msg)
		},
	})
	if err != nil {
		return err
	}
	return rt.Run(sigCtx)
}

func runPreflight(ctx context.Context, args []string, deps Deps) error {
	cfg, err := loadConfigFromArgs("preflight", args, deps.Stderr)
	if err != nil {
		return err
	}
	res, err := singbox.RunPreflight(ctx, cfg, deps.Runner, deps.LookPath)
	if err != nil {
		return err
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(deps.Stderr, "warning: %s\n", w)
	}
	fmt.Fprintf(deps.Stdout, "preflight passed (sing-box %s)\n", res.SingBoxVersion)
	return nil
}

func runGenConfig(args []string, deps Deps) error {
	cfg, err := loadConfigFromArgs("gen-config", args, deps.Stderr)
	if err != nil {
		return err
	}
	secret, generated, err := singbox.WriteGuardConfig(cfg)
	if err != nil {
		return err
	}
	fmt.Fprintf(deps.Stdout, "generated sing-box guard config: %s\n", cfg.SingBox.GuardConfigOutput)
	if generated {
		fmt.Fprintf(deps.Stdout, "generated random 32-byte clash_api.secret (save into config.yaml): %s\n", secret)
	}
	return nil
}

func runVerifyConfig(ctx context.Context, args []string, deps Deps) error {
	cfg, err := loadConfigFromArgs("verify-config", args, deps.Stderr)
	if err != nil {
		return err
	}
	if err := singbox.VerifyMerged(ctx, cfg, deps.Runner); err != nil {
		return err
	}
	fmt.Fprintln(deps.Stdout, "sing-box merged config verification passed")
	return nil
}

func runBackup(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cfgPath := fs.String("c", defaultConfigPath, "path to proxy-guard config.yaml")
	outPath := fs.String("o", "", "optional output file path for encrypted .tar.gz.age archive")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, app.DBFileName))
	if err != nil {
		return err
	}
	defer st.Close()

	fname, ciphertext, err := backup.CreateEncryptedArchive(ctx, cfg, st, time.Now())
	if err != nil {
		return err
	}
	dst := *outPath
	if dst == "" {
		dst = filepath.Join(cfg.DataDir, fname)
	}
	if err := os.WriteFile(dst, ciphertext, 0o600); err != nil {
		return fmt.Errorf("write encrypted backup: %w", err)
	}
	fmt.Fprintf(deps.Stdout, "encrypted backup written: %s (%d bytes)\n", dst, len(ciphertext))
	return nil
}
