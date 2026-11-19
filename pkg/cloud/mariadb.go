package cloud

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/go-sql-driver/mysql"
)

// MariaDB is the production Meta.
type MariaDB struct{ db *sql.DB }

// OpenMariaDB connects (DSN like "user:pass@tcp(host:3306)/ratlines")
// and creates the tables if they don't exist yet.
func OpenMariaDB(ctx context.Context, dsn string) (*MariaDB, error) {
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		return nil, fmt.Errorf("cloud: bad MariaDB DSN: %w", err)
	}
	cfg.ParseTime = true
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		return nil, err
	}
	db.SetConnMaxLifetime(5 * time.Minute)
	db.SetMaxOpenConns(16)
	var lastErr error
	for i := 0; i < 30; i++ { // MariaDB may still be starting
		if lastErr = db.PingContext(ctx); lastErr == nil {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("cloud: can't reach MariaDB: %w", lastErr)
	}
	for _, stmt := range schema {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return nil, fmt.Errorf("cloud: create schema: %w", err)
		}
	}
	return &MariaDB{db: db}, nil
}

var schema = []string{
	`CREATE TABLE IF NOT EXISTS users (
		id BIGINT AUTO_INCREMENT PRIMARY KEY,
		name VARCHAR(64) NOT NULL UNIQUE,
		owner VARCHAR(80) NULL UNIQUE,
		created DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
	) ENGINE=InnoDB`,
	// From before certificates: accounts had passwords and no owner.
	`ALTER TABLE users ADD COLUMN IF NOT EXISTS owner VARCHAR(80) NULL UNIQUE`,
	`ALTER TABLE users DROP COLUMN IF EXISTS pw_hash`,
	`CREATE TABLE IF NOT EXISTS sessions (
		token CHAR(64) PRIMARY KEY,
		user_id BIGINT NOT NULL,
		expires DATETIME(3) NOT NULL,
		FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	) ENGINE=InnoDB`,
	`CREATE TABLE IF NOT EXISTS files (
		id BIGINT AUTO_INCREMENT PRIMARY KEY,
		user_id BIGINT NOT NULL,
		name VARCHAR(255) NOT NULL,
		size BIGINT NOT NULL,
		created DATETIME(3) NOT NULL,
		wrapped_key VARBINARY(128) NOT NULL,
		UNIQUE KEY user_file (user_id, name),
		FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	) ENGINE=InnoDB`,
	`CREATE TABLE IF NOT EXISTS chunks (
		file_id BIGINT NOT NULL,
		idx INT NOT NULL,
		hash CHAR(64) NOT NULL,
		size INT NOT NULL,
		PRIMARY KEY (file_id, idx),
		KEY chunk_hash (hash),
		FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE CASCADE
	) ENGINE=InnoDB`,
	`CREATE TABLE IF NOT EXISTS placements (
		hash CHAR(64) NOT NULL,
		node VARCHAR(255) NOT NULL,
		PRIMARY KEY (hash, node)
	) ENGINE=InnoDB`,
}

func (m *MariaDB) Close() error { return m.db.Close() }

func isDup(err error) bool {
	var me *mysql.MySQLError
	return errors.As(err, &me) && me.Number == 1062
}

func (m *MariaDB) userBy(ctx context.Context, col, v string) (User, error) {
	var u User
	var owner sql.NullString
	err := m.db.QueryRowContext(ctx, `SELECT id, name, owner FROM users WHERE `+col+` = ?`, v).Scan(&u.ID, &u.Name, &owner)
	if errors.Is(err, sql.ErrNoRows) {
		return u, ErrNotFound
	}
	u.Owner = owner.String
	return u, err
}

func (m *MariaDB) UserForOwner(ctx context.Context, owner, name string) (User, error) {
	if u, err := m.userBy(ctx, "owner", owner); err == nil || !errors.Is(err, ErrNotFound) {
		return u, err
	}
	base := name
	for i := 2; i < 100; i++ {
		_, err := m.db.ExecContext(ctx, `INSERT INTO users (name, owner) VALUES (?, ?)`, name, owner)
		if err == nil {
			break
		}
		if !isDup(err) {
			return User{}, err
		}
		if u, err := m.userBy(ctx, "owner", owner); err == nil {
			return u, nil // made meanwhile
		}
		name = fmt.Sprintf("%s (%d)", base, i)
	}
	return m.userBy(ctx, "owner", owner)
}

func (m *MariaDB) LinkOwner(ctx context.Context, name, owner string) error {
	res, err := m.db.ExecContext(ctx, `UPDATE users SET owner = ? WHERE name = ?`, owner, name)
	if isDup(err) {
		return ErrExists
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// MariaDB counts changed rows: linking again changes nothing.
		if u, err := m.userBy(ctx, "name", name); err != nil || u.Owner != owner {
			return ErrNotFound
		}
	}
	return nil
}

func (m *MariaDB) CreateSession(ctx context.Context, tok string, uid int64, exp time.Time) error {
	_, err := m.db.ExecContext(ctx, `INSERT INTO sessions (token, user_id, expires) VALUES (?, ?, ?)`, tok, uid, exp.UTC())
	return err
}

func (m *MariaDB) SessionUser(ctx context.Context, tok string) (User, error) {
	var u User
	var owner sql.NullString
	err := m.db.QueryRowContext(ctx, `SELECT u.id, u.name, u.owner FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token = ? AND s.expires > UTC_TIMESTAMP(3)`, tok).Scan(&u.ID, &u.Name, &owner)
	if errors.Is(err, sql.ErrNoRows) {
		return u, ErrNotFound
	}
	u.Owner = owner.String
	return u, err
}

func (m *MariaDB) DeleteSession(ctx context.Context, tok string) error {
	_, err := m.db.ExecContext(ctx, `DELETE FROM sessions WHERE token = ? OR expires < UTC_TIMESTAMP(3)`, tok)
	return err
}

func (m *MariaDB) CreateFile(ctx context.Context, f File, chunks []Chunk, placed map[string][]string) (int64, error) {
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `INSERT INTO files (user_id, name, size, created, wrapped_key) VALUES (?, ?, ?, ?, ?)`,
		f.UserID, f.Name, f.Size, f.Created.UTC(), f.WrappedKey)
	if isDup(err) {
		return 0, ErrExists
	}
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	for _, c := range chunks {
		if _, err := tx.ExecContext(ctx, `INSERT INTO chunks (file_id, idx, hash, size) VALUES (?, ?, ?, ?)`, id, c.Index, c.Hash, c.Size); err != nil {
			return 0, err
		}
	}
	for h, nodes := range placed {
		for _, n := range nodes {
			if _, err := tx.ExecContext(ctx, `INSERT IGNORE INTO placements (hash, node) VALUES (?, ?)`, h, n); err != nil {
				return 0, err
			}
		}
	}
	return id, tx.Commit()
}

func (m *MariaDB) Files(ctx context.Context, uid int64) ([]File, error) {
	rows, err := m.db.QueryContext(ctx, `SELECT id, name, size, created FROM files WHERE user_id = ? ORDER BY name`, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []File
	for rows.Next() {
		f := File{UserID: uid}
		if err := rows.Scan(&f.ID, &f.Name, &f.Size, &f.Created); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (m *MariaDB) File(ctx context.Context, uid, fid int64) (File, []Chunk, error) {
	f := File{UserID: uid}
	err := m.db.QueryRowContext(ctx, `SELECT id, name, size, created, wrapped_key FROM files WHERE id = ? AND user_id = ?`, fid, uid).
		Scan(&f.ID, &f.Name, &f.Size, &f.Created, &f.WrappedKey)
	if errors.Is(err, sql.ErrNoRows) {
		return f, nil, ErrNotFound
	}
	if err != nil {
		return f, nil, err
	}
	rows, err := m.db.QueryContext(ctx, `SELECT idx, hash, size FROM chunks WHERE file_id = ? ORDER BY idx`, fid)
	if err != nil {
		return f, nil, err
	}
	defer rows.Close()
	var chunks []Chunk
	for rows.Next() {
		var c Chunk
		if err := rows.Scan(&c.Index, &c.Hash, &c.Size); err != nil {
			return f, nil, err
		}
		chunks = append(chunks, c)
	}
	return f, chunks, rows.Err()
}

func (m *MariaDB) DeleteFile(ctx context.Context, uid, fid int64) (map[string][]string, error) {
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var owner int64
	if err := tx.QueryRowContext(ctx, `SELECT user_id FROM files WHERE id = ? FOR UPDATE`, fid).Scan(&owner); err != nil || owner != uid {
		return nil, ErrNotFound
	}
	rows, err := tx.QueryContext(ctx, `SELECT c.hash, p.node FROM chunks c LEFT JOIN placements p ON p.hash = c.hash WHERE c.file_id = ?`, fid)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for rows.Next() {
		var h string
		var n sql.NullString
		if err := rows.Scan(&h, &n); err != nil {
			rows.Close()
			return nil, err
		}
		if n.Valid {
			out[h] = append(out[h], n.String)
		} else if _, ok := out[h]; !ok {
			out[h] = nil
		}
	}
	rows.Close()
	for h := range out {
		if _, err := tx.ExecContext(ctx, `DELETE FROM placements WHERE hash = ?`, h); err != nil {
			return nil, err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM files WHERE id = ?`, fid); err != nil {
		return nil, err
	}
	return out, tx.Commit()
}

func (m *MariaDB) Placements(ctx context.Context, h string) ([]string, error) {
	rows, err := m.db.QueryContext(ctx, `SELECT node FROM placements WHERE hash = ? ORDER BY node`, h)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (m *MariaDB) AllPlacements(ctx context.Context) (map[string][]string, error) {
	rows, err := m.db.QueryContext(ctx, `SELECT c.hash, p.node FROM (SELECT DISTINCT hash FROM chunks) c LEFT JOIN placements p ON p.hash = c.hash`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var h string
		var n sql.NullString
		if err := rows.Scan(&h, &n); err != nil {
			return nil, err
		}
		if n.Valid {
			out[h] = append(out[h], n.String)
		} else if _, ok := out[h]; !ok {
			out[h] = nil
		}
	}
	return out, rows.Err()
}

func (m *MariaDB) AddPlacement(ctx context.Context, h, n string) error {
	_, err := m.db.ExecContext(ctx, `INSERT IGNORE INTO placements (hash, node) VALUES (?, ?)`, h, n)
	return err
}

func (m *MariaDB) RemovePlacement(ctx context.Context, h, n string) error {
	_, err := m.db.ExecContext(ctx, `DELETE FROM placements WHERE hash = ? AND node = ?`, h, n)
	return err
}
