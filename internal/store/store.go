package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"proxy-guard/internal/identity"

	_ "modernc.org/sqlite"
)

type ExitReason string

const (
	ExitReasonFirstStart ExitReason = "first_start"
	ExitReasonNormal     ExitReason = "normal"
	ExitReasonAbnormal   ExitReason = "abnormal"

	runtimeStateKeyLastRun = "run_state"
	runStateRunning        = "running"
	runStateStopped        = "stopped"
)

type TrafficBucketKey struct {
	Hour string
	identity.Attribution
}

type TrafficDelta struct {
	Up   int64
	Down int64
}

type TrafficHourlyRow struct {
	Key   TrafficBucketKey
	Delta TrafficDelta
}

type TrafficHourlyFilter struct {
	FromHour   string
	ToHour     string
	User       string
	Source     string
	InboundTag string
	Protocol   string
	Limit      int
}

type NICUsageRow struct {
	Minute string
	Iface  string
	RX     int64
	TX     int64
}

type AlertFilter struct {
	From  *time.Time
	To    *time.Time
	Rule  string
	User  string
	Limit int
}

type BanFilter struct {
	From   *time.Time
	To     *time.Time
	State  BanState
	Kind   BanKind
	Target string
	Limit  int
}

type AuditFilter struct {
	From   *time.Time
	To     *time.Time
	Action string
	Actor  string
	Limit  int
}

type AlertRecord struct {
	ID           int64
	TS           time.Time
	Rule         string
	ContextJSON  string
	SnapshotJSON string
}

type BanKind string
type BanState string

const (
	BanKindUser BanKind = "user"
	BanKindIP   BanKind = "ip"

	BanStateActive  BanState = "active"
	BanStateExpired BanState = "expired"
	BanStateRevoked BanState = "revoked"
)

type BanRecord struct {
	ID        int64
	Kind      BanKind
	Target    string
	Ports     string
	Reason    string
	CreatedAt time.Time
	ExpiresAt *time.Time
	State     BanState
	Actor     string
}

type AuditRecord struct {
	ID         int64
	TS         time.Time
	Actor      string
	Action     string
	ParamsJSON string
	Result     string
}

type QuotaRecord struct {
	Scope        string
	Target       string
	MonthlyBytes int64
	OnFull       string
}

type TCLimitRecord struct {
	IP           string
	DownloadMbps int
	UploadMbps   int
}

type PendingActionRecord struct {
	Nonce       string
	PayloadJSON string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	State       string
}

type Store struct {
	db *sql.DB
}

func Open(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("create sqlite data directory: %w", err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite db: %w", err)
	}
	// SQLite handles concurrent writers cleanly with a single connection pool slot + WAL.
	db.SetMaxOpenConns(1)

	st := &Store{db: db}
	if err := st.init(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return st, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) init(ctx context.Context) error {
	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA busy_timeout=5000;",
	}
	for _, p := range pragmas {
		if _, err := s.db.ExecContext(ctx, p); err != nil {
			return fmt.Errorf("apply sqlite pragma %q: %w", p, err)
		}
	}
	return s.migrate(ctx)
}

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			applied_at TEXT NOT NULL
		);
	`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	var current int
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&current); err != nil {
		return fmt.Errorf("query schema version: %w", err)
	}
	if current >= 1 {
		return s.migrateV2(ctx, current)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin migration tx: %w", err)
	}
	defer tx.Rollback()

	stmts := []string{
		`CREATE TABLE IF NOT EXISTS traffic_hourly (
			hour TEXT NOT NULL,
			source TEXT NOT NULL,
			inbound_tag TEXT NOT NULL,
			protocol TEXT NOT NULL,
			user TEXT NOT NULL,
			up INTEGER NOT NULL DEFAULT 0,
			down INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (hour, source, inbound_tag, protocol, user)
		);`,
		`CREATE TABLE IF NOT EXISTS traffic_monthly (
			cycle TEXT NOT NULL,
			source TEXT NOT NULL,
			inbound_tag TEXT NOT NULL,
			protocol TEXT NOT NULL,
			user TEXT NOT NULL,
			up INTEGER NOT NULL DEFAULT 0,
			down INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (cycle, source, inbound_tag, protocol, user)
		);`,
		`CREATE TABLE IF NOT EXISTS nic_usage (
			minute TEXT NOT NULL,
			iface TEXT NOT NULL,
			rx INTEGER NOT NULL DEFAULT 0,
			tx INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (minute, iface)
		);`,
		`CREATE TABLE IF NOT EXISTS bans (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			kind TEXT NOT NULL,
			target TEXT NOT NULL,
			ports TEXT NOT NULL DEFAULT '',
			reason TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			expires_at TEXT,
			state TEXT NOT NULL,
			actor TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS alerts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ts TEXT NOT NULL,
			rule TEXT NOT NULL,
			context_json TEXT NOT NULL,
			snapshot_json TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS pending_actions (
			nonce TEXT PRIMARY KEY,
			payload_json TEXT NOT NULL,
			created_at TEXT NOT NULL,
			expires_at TEXT NOT NULL,
			state TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS audit (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ts TEXT NOT NULL,
			actor TEXT NOT NULL,
			action TEXT NOT NULL,
			params_json TEXT NOT NULL,
			result TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS quotas (
			scope TEXT NOT NULL,
			target TEXT NOT NULL,
			monthly_bytes INTEGER NOT NULL,
			on_full TEXT NOT NULL,
			PRIMARY KEY (scope, target)
		);`,
		`CREATE TABLE IF NOT EXISTS runtime_state (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		);`,
	}

	for _, stmt := range stmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("apply migration v1: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_migrations (version, applied_at) VALUES (1, ?)`,
		time.Now().UTC().Format(time.RFC3339),
	); err != nil {
		return fmt.Errorf("record migration v1: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.migrateV2(ctx, 1)
}

func (s *Store) migrateV2(ctx context.Context, current int) error {
	if current < 2 {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration v2 tx: %w", err)
		}
		defer tx.Rollback()

		if _, err := tx.ExecContext(ctx, `
			CREATE TABLE IF NOT EXISTS tc_limits (
				ip TEXT PRIMARY KEY,
				download_mbps INTEGER NOT NULL DEFAULT 0,
				upload_mbps INTEGER NOT NULL DEFAULT 0
			);
		`); err != nil {
			return fmt.Errorf("apply migration v2: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_migrations (version, applied_at) VALUES (2, ?)`,
			time.Now().UTC().Format(time.RFC3339),
		); err != nil {
			return fmt.Errorf("record migration v2: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		current = 2
	}
	return s.migrateV3(ctx, current)
}

func (s *Store) migrateV3(ctx context.Context, current int) error {
	if current >= 3 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin migration v3 tx: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS quota_notifications (
			cycle TEXT NOT NULL,
			scope TEXT NOT NULL,
			target TEXT NOT NULL,
			tier INTEGER NOT NULL,
			notified_at TEXT NOT NULL,
			PRIMARY KEY (cycle, scope, target, tier)
		);
	`); err != nil {
		return fmt.Errorf("apply migration v3: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_migrations (version, applied_at) VALUES (3, ?)`,
		time.Now().UTC().Format(time.RFC3339),
	); err != nil {
		return fmt.Errorf("record migration v3: %w", err)
	}
	return tx.Commit()
}

func (s *Store) JournalMode(ctx context.Context) (string, error) {
	var mode string
	if err := s.db.QueryRowContext(ctx, "PRAGMA journal_mode;").Scan(&mode); err != nil {
		return "", err
	}
	return mode, nil
}

func (s *Store) TableExists(ctx context.Context, tableName string) (bool, error) {
	var name string
	err := s.db.QueryRowContext(ctx,
		`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, tableName,
	).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// FlushTrafficHourly writes accumulated hourly traffic deltas in a single transaction.
func (s *Store) FlushTrafficHourly(ctx context.Context, buckets map[TrafficBucketKey]TrafficDelta) error {
	if len(buckets) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin traffic flush tx: %w", err)
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO traffic_hourly (hour, source, inbound_tag, protocol, user, up, down)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(hour, source, inbound_tag, protocol, user)
		DO UPDATE SET up = up + excluded.up, down = down + excluded.down
	`)
	if err != nil {
		return fmt.Errorf("prepare traffic upsert: %w", err)
	}
	defer stmt.Close()

	for k, d := range buckets {
		if d.Up == 0 && d.Down == 0 {
			continue
		}
		if _, err := stmt.ExecContext(ctx, k.Hour, k.Source, k.InboundTag, k.Protocol, k.User, d.Up, d.Down); err != nil {
			return fmt.Errorf("upsert traffic_hourly: %w", err)
		}
	}
	return tx.Commit()
}

func (s *Store) QueryTrafficHourly(ctx context.Context) ([]TrafficHourlyRow, error) {
	return s.QueryTrafficHourlySince(ctx, "")
}

func (s *Store) QueryTrafficHourlySince(ctx context.Context, startHour string) ([]TrafficHourlyRow, error) {
	return s.QueryTrafficHourlyRange(ctx, TrafficHourlyFilter{FromHour: startHour})
}

func (s *Store) QueryTrafficHourlyRange(ctx context.Context, f TrafficHourlyFilter) ([]TrafficHourlyRow, error) {
	query := `SELECT hour, source, inbound_tag, protocol, user, up, down FROM traffic_hourly WHERE 1=1`
	var args []any
	if f.FromHour != "" {
		query += ` AND hour >= ?`
		args = append(args, f.FromHour)
	}
	if f.ToHour != "" {
		query += ` AND hour <= ?`
		args = append(args, f.ToHour)
	}
	if f.User != "" {
		query += ` AND user = ?`
		args = append(args, f.User)
	}
	if f.Source != "" {
		query += ` AND source = ?`
		args = append(args, f.Source)
	}
	if f.InboundTag != "" {
		query += ` AND inbound_tag = ?`
		args = append(args, f.InboundTag)
	}
	if f.Protocol != "" {
		query += ` AND protocol = ?`
		args = append(args, f.Protocol)
	}
	query += ` ORDER BY hour, source, inbound_tag, protocol, user`
	if f.Limit > 0 {
		query += ` LIMIT ?`
		args = append(args, f.Limit)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []TrafficHourlyRow
	for rows.Next() {
		var r TrafficHourlyRow
		if err := rows.Scan(&r.Key.Hour, &r.Key.Source, &r.Key.InboundTag, &r.Key.Protocol, &r.Key.User, &r.Delta.Up, &r.Delta.Down); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

func (s *Store) RecordNICUsage(ctx context.Context, minute, iface string, rx, tx int64) error {
	if rx == 0 && tx == 0 {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO nic_usage (minute, iface, rx, tx)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(minute, iface) DO UPDATE SET rx = rx + excluded.rx, tx = tx + excluded.tx
	`, minute, iface, rx, tx)
	return err
}

func (s *Store) QueryNICUsageSince(ctx context.Context, iface, startMinute string) (rx, tx int64, err error) {
	err = s.db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(rx), 0), COALESCE(SUM(tx), 0)
		FROM nic_usage
		WHERE iface = ? AND minute >= ?
	`, iface, startMinute).Scan(&rx, &tx)
	return rx, tx, err
}

func (s *Store) QueryNICUsageRange(ctx context.Context, iface, fromMinute, toMinute string, limit int) ([]NICUsageRow, error) {
	query := `SELECT minute, iface, rx, tx FROM nic_usage WHERE 1=1`
	var args []any
	if iface != "" {
		query += ` AND iface = ?`
		args = append(args, iface)
	}
	if fromMinute != "" {
		query += ` AND minute >= ?`
		args = append(args, fromMinute)
	}
	if toMinute != "" {
		query += ` AND minute <= ?`
		args = append(args, toMinute)
	}
	query += ` ORDER BY minute ASC`
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []NICUsageRow
	for rows.Next() {
		var r NICUsageRow
		if err := rows.Scan(&r.Minute, &r.Iface, &r.RX, &r.TX); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) RollupTrafficMonthly(ctx context.Context, cycle, startHour, endHour string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `DELETE FROM traffic_monthly WHERE cycle = ?`, cycle); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO traffic_monthly (cycle, source, inbound_tag, protocol, user, up, down)
		SELECT ?, source, inbound_tag, protocol, user, SUM(up), SUM(down)
		FROM traffic_hourly
		WHERE hour >= ? AND hour < ?
		GROUP BY source, inbound_tag, protocol, user
	`, cycle, startHour, endHour); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) QueryTrafficMonthly(ctx context.Context, cycle string) ([]TrafficHourlyRow, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT cycle, source, inbound_tag, protocol, user, up, down
		FROM traffic_monthly
		WHERE cycle = ?
		ORDER BY source, inbound_tag, protocol, user
	`, cycle)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TrafficHourlyRow
	for rows.Next() {
		var r TrafficHourlyRow
		if err := rows.Scan(&r.Key.Hour, &r.Key.Source, &r.Key.InboundTag, &r.Key.Protocol, &r.Key.User, &r.Delta.Up, &r.Delta.Down); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CleanupRetention enforces per-table retention policies while preserving bans permanently.
func (s *Store) CleanupRetention(ctx context.Context, now time.Time, loc *time.Location) error {
	if loc == nil {
		loc = time.UTC
	}
	local := now.In(loc)
	hourlyCutoff := local.AddDate(0, 0, -90).Format("2006-01-02T15")
	monthlyCutoff := local.AddDate(0, -24, 0).Format("2006-01")
	nicCutoff := local.AddDate(0, -24, 0).Format("2006-01-02T15:04")
	alertsCutoff := now.UTC().AddDate(0, 0, -14).Format(time.RFC3339)
	pendingCutoff := now.UTC().AddDate(0, 0, -1).Format(time.RFC3339)
	auditCutoff := now.UTC().AddDate(0, 0, -180).Format(time.RFC3339)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	cleanups := []struct {
		query string
		arg   string
	}{
		{`DELETE FROM traffic_hourly WHERE hour < ?`, hourlyCutoff},
		{`DELETE FROM traffic_monthly WHERE cycle < ?`, monthlyCutoff},
		{`DELETE FROM quota_notifications WHERE cycle < ?`, monthlyCutoff},
		{`DELETE FROM nic_usage WHERE minute < ?`, nicCutoff},
		{`DELETE FROM alerts WHERE ts < ?`, alertsCutoff},
		{`DELETE FROM pending_actions WHERE created_at < ?`, pendingCutoff},
		{`DELETE FROM audit WHERE ts < ?`, auditCutoff},
	}
	for _, c := range cleanups {
		if _, err := tx.ExecContext(ctx, c.query, c.arg); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) RecordStartupAndGetLastExit(ctx context.Context, now time.Time) (ExitReason, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	var prev string
	err = tx.QueryRowContext(ctx, `SELECT value FROM runtime_state WHERE key=?`, runtimeStateKeyLastRun).Scan(&prev)
	reason := ExitReasonFirstStart
	if err == nil {
		if prev == runStateStopped {
			reason = ExitReasonNormal
		} else {
			reason = ExitReasonAbnormal
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}

	if err := upsertRuntimeState(ctx, tx, runtimeStateKeyLastRun, runStateRunning); err != nil {
		return "", err
	}
	if err := upsertRuntimeState(ctx, tx, "last_started_at", now.UTC().Format(time.RFC3339)); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return reason, nil
}

func (s *Store) RecordGracefulShutdown(ctx context.Context, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if err := upsertRuntimeState(ctx, tx, runtimeStateKeyLastRun, runStateStopped); err != nil {
		return err
	}
	if err := upsertRuntimeState(ctx, tx, "last_stopped_at", now.UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	return tx.Commit()
}

func upsertRuntimeState(ctx context.Context, tx *sql.Tx, key, value string) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO runtime_state (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value
	`, key, value)
	return err
}

func (s *Store) InsertAlert(ctx context.Context, rec AlertRecord) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO alerts (ts, rule, context_json, snapshot_json)
		VALUES (?, ?, ?, ?)
	`, rec.TS.UTC().Format(time.RFC3339), rec.Rule, rec.ContextJSON, rec.SnapshotJSON)
	return err
}

func (s *Store) QueryAlerts(ctx context.Context, limit int) ([]AlertRecord, error) {
	return s.QueryAlertsRange(ctx, AlertFilter{Limit: limit})
}

func (s *Store) QueryAlertsRange(ctx context.Context, f AlertFilter) ([]AlertRecord, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	query := `SELECT id, ts, rule, context_json, snapshot_json FROM alerts WHERE 1=1`
	var args []any
	if f.From != nil {
		query += ` AND ts >= ?`
		args = append(args, f.From.UTC().Format(time.RFC3339))
	}
	if f.To != nil {
		query += ` AND ts <= ?`
		args = append(args, f.To.UTC().Format(time.RFC3339))
	}
	if f.Rule != "" {
		query += ` AND rule = ?`
		args = append(args, f.Rule)
	}
	query += ` ORDER BY id DESC`
	if f.User == "" {
		query += ` LIMIT ?`
		args = append(args, limit)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AlertRecord
	for rows.Next() {
		var r AlertRecord
		var rawTS string
		if err := rows.Scan(&r.ID, &rawTS, &r.Rule, &r.ContextJSON, &r.SnapshotJSON); err != nil {
			return nil, err
		}
		if f.User != "" {
			var attr identity.Attribution
			_ = json.Unmarshal([]byte(r.ContextJSON), &attr)
			if !strings.EqualFold(attr.User, f.User) {
				continue
			}
		}
		if parsed, err := time.Parse(time.RFC3339, rawTS); err == nil {
			r.TS = parsed
		}
		out = append(out, r)
		if len(out) >= limit {
			break
		}
	}
	return out, rows.Err()
}

func (s *Store) InsertBan(ctx context.Context, rec BanRecord) (int64, error) {
	var exp sql.NullString
	if rec.ExpiresAt != nil {
		exp = sql.NullString{String: rec.ExpiresAt.UTC().Format(time.RFC3339), Valid: true}
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO bans (kind, target, ports, reason, created_at, expires_at, state, actor)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, string(rec.Kind), rec.Target, rec.Ports, rec.Reason, rec.CreatedAt.UTC().Format(time.RFC3339), exp, string(rec.State), rec.Actor)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListActiveBans(ctx context.Context, kind BanKind) ([]BanRecord, error) {
	return s.QueryBansRange(ctx, BanFilter{State: BanStateActive, Kind: kind})
}

func (s *Store) QueryBansRange(ctx context.Context, f BanFilter) ([]BanRecord, error) {
	query := `SELECT id, kind, target, ports, reason, created_at, expires_at, state, actor FROM bans WHERE 1=1`
	var args []any
	if f.From != nil {
		query += ` AND created_at >= ?`
		args = append(args, f.From.UTC().Format(time.RFC3339))
	}
	if f.To != nil {
		query += ` AND created_at <= ?`
		args = append(args, f.To.UTC().Format(time.RFC3339))
	}
	if f.State != "" {
		query += ` AND state = ?`
		args = append(args, string(f.State))
	}
	if f.Kind != "" {
		query += ` AND kind = ?`
		args = append(args, string(f.Kind))
	}
	if f.Target != "" {
		query += ` AND target = ?`
		args = append(args, f.Target)
	}
	if f.Limit > 0 {
		query += ` ORDER BY id DESC LIMIT ?`
		args = append(args, f.Limit)
	} else {
		query += ` ORDER BY id ASC`
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []BanRecord
	for rows.Next() {
		var r BanRecord
		var kindStr, stateStr, createdStr string
		var expStr sql.NullString
		if err := rows.Scan(&r.ID, &kindStr, &r.Target, &r.Ports, &r.Reason, &createdStr, &expStr, &stateStr, &r.Actor); err != nil {
			return nil, err
		}
		r.Kind = BanKind(kindStr)
		r.State = BanState(stateStr)
		if t, err := time.Parse(time.RFC3339, createdStr); err == nil {
			r.CreatedAt = t
		}
		if expStr.Valid && expStr.String != "" {
			if t, err := time.Parse(time.RFC3339, expStr.String); err == nil {
				r.ExpiresAt = &t
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UpdateBanState(ctx context.Context, id int64, state BanState) error {
	_, err := s.db.ExecContext(ctx, `UPDATE bans SET state = ? WHERE id = ?`, string(state), id)
	return err
}

func (s *Store) InsertAudit(ctx context.Context, rec AuditRecord) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO audit (ts, actor, action, params_json, result)
		VALUES (?, ?, ?, ?, ?)
	`, rec.TS.UTC().Format(time.RFC3339), rec.Actor, rec.Action, rec.ParamsJSON, rec.Result)
	return err
}

func (s *Store) QueryAudits(ctx context.Context, limit int) ([]AuditRecord, error) {
	return s.QueryAuditsRange(ctx, AuditFilter{Limit: limit})
}

func (s *Store) QueryAuditsRange(ctx context.Context, f AuditFilter) ([]AuditRecord, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	query := `SELECT id, ts, actor, action, params_json, result FROM audit WHERE 1=1`
	var args []any
	if f.From != nil {
		query += ` AND ts >= ?`
		args = append(args, f.From.UTC().Format(time.RFC3339))
	}
	if f.To != nil {
		query += ` AND ts <= ?`
		args = append(args, f.To.UTC().Format(time.RFC3339))
	}
	if f.Action != "" {
		query += ` AND action = ?`
		args = append(args, f.Action)
	}
	if f.Actor != "" {
		query += ` AND actor = ?`
		args = append(args, f.Actor)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AuditRecord
	for rows.Next() {
		var r AuditRecord
		var tsStr string
		if err := rows.Scan(&r.ID, &tsStr, &r.Actor, &r.Action, &r.ParamsJSON, &r.Result); err != nil {
			return nil, err
		}
		if t, err := time.Parse(time.RFC3339, tsStr); err == nil {
			r.TS = t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UpsertQuota(ctx context.Context, q QuotaRecord) error {
	target := q.Target
	if target == "" {
		target = "*"
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO quotas (scope, target, monthly_bytes, on_full)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(scope, target) DO UPDATE
		SET monthly_bytes = excluded.monthly_bytes, on_full = excluded.on_full
	`, q.Scope, target, q.MonthlyBytes, q.OnFull)
	return err
}

// TryMarkQuotaNotified atomically records a sent quota tier notification for a
// billing cycle. It returns true only the first time a (cycle, scope, target, tier)
// tuple is marked, preventing duplicate alerts or repeat auto-bans across restarts.
func (s *Store) TryMarkQuotaNotified(ctx context.Context, cycle, scope, target string, tier int, now time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
		INSERT OR IGNORE INTO quota_notifications (cycle, scope, target, tier, notified_at)
		VALUES (?, ?, ?, ?, ?)
	`, cycle, scope, target, tier, now.UTC().Format(time.RFC3339))
	if err != nil {
		return false, fmt.Errorf("mark quota notification: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (s *Store) ListQuotas(ctx context.Context) ([]QuotaRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT scope, target, monthly_bytes, on_full
		FROM quotas
		ORDER BY scope, target
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []QuotaRecord
	for rows.Next() {
		var r QuotaRecord
		if err := rows.Scan(&r.Scope, &r.Target, &r.MonthlyBytes, &r.OnFull); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// VacuumInto produces an online consistent SQLite snapshot at dstPath.
func (s *Store) VacuumInto(ctx context.Context, dstPath string) error {
	_, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, dstPath)
	return err
}

func (s *Store) UpsertTCLimit(ctx context.Context, rec TCLimitRecord) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO tc_limits (ip, download_mbps, upload_mbps)
		VALUES (?, ?, ?)
		ON CONFLICT(ip) DO UPDATE
		SET download_mbps = excluded.download_mbps, upload_mbps = excluded.upload_mbps
	`, rec.IP, rec.DownloadMbps, rec.UploadMbps)
	return err
}

func (s *Store) ListTCLimits(ctx context.Context) ([]TCLimitRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT ip, download_mbps, upload_mbps
		FROM tc_limits
		ORDER BY ip ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TCLimitRecord
	for rows.Next() {
		var r TCLimitRecord
		if err := rows.Scan(&r.IP, &r.DownloadMbps, &r.UploadMbps); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) InsertPendingAction(ctx context.Context, rec PendingActionRecord) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO pending_actions (nonce, payload_json, created_at, expires_at, state)
		VALUES (?, ?, ?, ?, ?)
	`, rec.Nonce, rec.PayloadJSON, rec.CreatedAt.UTC().Format(time.RFC3339), rec.ExpiresAt.UTC().Format(time.RFC3339), rec.State)
	return err
}

// ConsumePendingAction atomically transitions a pending action to newState if it
// exists, is still "pending", and has not expired at now.
func (s *Store) ConsumePendingAction(ctx context.Context, nonce string, now time.Time, newState string) (*PendingActionRecord, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var rec PendingActionRecord
	var createdStr, expiresStr string
	err = tx.QueryRowContext(ctx, `
		SELECT nonce, payload_json, created_at, expires_at, state
		FROM pending_actions
		WHERE nonce = ?
	`, nonce).Scan(&rec.Nonce, &rec.PayloadJSON, &createdStr, &expiresStr, &rec.State)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("proposal nonce not found")
	}
	if err != nil {
		return nil, err
	}
	rec.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	rec.ExpiresAt, _ = time.Parse(time.RFC3339, expiresStr)

	if rec.State != "pending" {
		return nil, fmt.Errorf("proposal already %s", rec.State)
	}
	if now.UTC().After(rec.ExpiresAt) {
		_, _ = tx.ExecContext(ctx, `UPDATE pending_actions SET state = 'expired' WHERE nonce = ?`, nonce)
		_ = tx.Commit()
		return nil, errors.New("proposal expired")
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE pending_actions SET state = ? WHERE nonce = ? AND state = 'pending'
	`, newState, nonce)
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return nil, errors.New("proposal already consumed")
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	rec.State = newState
	return &rec, nil
}
