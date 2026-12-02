// Package store persists NAMES state in a single SQLite file so the gateway
// keeps working when the cloud control plane is unreachable.
package store

import (
	"database/sql"
	"fmt"
	"time"

	_ "modernc.org/sqlite"

	"names/internal/quota"
)

type Store struct {
	db *sql.DB
}

type Device struct {
	ID        string    `json:"id"`
	MAC       string    `json:"mac"`
	IP        string    `json:"ip"`
	Name      string    `json:"name"`
	Group     string    `json:"group"`
	User      string    `json:"user"`
	Blocked   bool      `json:"blocked"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

type Event struct {
	ID     int64     `json:"id"`
	TS     time.Time `json:"ts"`
	Kind   string    `json:"kind"`
	Device string    `json:"device,omitempty"`
	Detail string    `json:"detail"`
}

func Open(path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // modernc/sqlite is happiest with one writer
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate() error {
	schema := []string{
		`CREATE TABLE IF NOT EXISTS devices (
id TEXT PRIMARY KEY, mac TEXT UNIQUE NOT NULL, ip TEXT, name TEXT,
grp TEXT, usr TEXT, blocked INTEGER NOT NULL DEFAULT 0,
first_seen TEXT NOT NULL, last_seen TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS leases (
mac TEXT PRIMARY KEY, ip TEXT NOT NULL, hostname TEXT,
expires TEXT NOT NULL, updated TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS counters (
day TEXT NOT NULL, device TEXT NOT NULL, down INTEGER NOT NULL,
up INTEGER NOT NULL, PRIMARY KEY (day, device))`,
		`CREATE TABLE IF NOT EXISTS events (
id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
kind TEXT NOT NULL, device TEXT, detail TEXT NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS events_ts ON events(ts)`,
		`CREATE TABLE IF NOT EXISTS domain_lists (
kind TEXT NOT NULL, domain TEXT NOT NULL, created TEXT NOT NULL,
PRIMARY KEY (kind, domain))`,
	}
	for _, q := range schema {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	return nil
}

func (s *Store) UpsertDevice(d Device) error {
	if d.FirstSeen.IsZero() {
		d.FirstSeen = time.Now()
	}
	if d.LastSeen.IsZero() {
		d.LastSeen = d.FirstSeen
	}
	_, err := s.db.Exec(`INSERT INTO devices(id,mac,ip,name,grp,usr,blocked,first_seen,last_seen)
VALUES(?,?,?,?,?,?,?,?,?)
ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip, name=excluded.name, grp=excluded.grp,
usr=excluded.usr, blocked=excluded.blocked, last_seen=excluded.last_seen`,
		d.ID, d.MAC, d.IP, d.Name, d.Group, d.User, boolInt(d.Blocked),
		d.FirstSeen.UTC().Format(time.RFC3339), d.LastSeen.UTC().Format(time.RFC3339))
	return err
}

func (s *Store) ListDevices() ([]Device, error) {
	rows, err := s.db.Query(`SELECT id,mac,COALESCE(ip,''),COALESCE(name,''),COALESCE(grp,''),COALESCE(usr,''),blocked,first_seen,last_seen FROM devices ORDER BY last_seen DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		var d Device
		var first, last string
		var blocked int
		if err := rows.Scan(&d.ID, &d.MAC, &d.IP, &d.Name, &d.Group, &d.User, &blocked, &first, &last); err != nil {
			return nil, err
		}
		d.Blocked = blocked != 0
		d.FirstSeen, _ = time.Parse(time.RFC3339, first)
		d.LastSeen, _ = time.Parse(time.RFC3339, last)
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) PutLease(mac, ip, hostname string, expires time.Time) error {
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.Exec(`INSERT INTO leases(mac,ip,hostname,expires,updated) VALUES(?,?,?,?,?)
ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip, hostname=excluded.hostname,
expires=excluded.expires, updated=excluded.updated`,
		mac, ip, hostname, expires.UTC().Format(time.RFC3339), now)
	return err
}

func (s *Store) SaveCounters(day string, usage map[string]quota.Usage) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for dev, u := range usage {
		if _, err := tx.Exec(`INSERT INTO counters(day,device,down,up) VALUES(?,?,?,?)
ON CONFLICT(day,device) DO UPDATE SET down=excluded.down, up=excluded.up`,
			day, dev, u.Down, u.Up); err != nil {
			return err
		}
	}
	return tx.Commit()
}

type UsageRow struct {
	Day    string
	Device string
	Down   int64
	Up     int64
}

// UsageSince returns persisted counters from a quota-day key onward.
func (s *Store) UsageSince(since string) ([]UsageRow, error) {
	rows, err := s.db.Query(`SELECT day,device,down,up FROM counters WHERE day >= ? ORDER BY day DESC, down DESC`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UsageRow
	for rows.Next() {
		var r UsageRow
		if err := rows.Scan(&r.Day, &r.Device, &r.Down, &r.Up); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) LoadCounters(day string) (map[string]quota.Usage, error) {
	rows, err := s.db.Query(`SELECT device,down,up FROM counters WHERE day=?`, day)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]quota.Usage{}
	for rows.Next() {
		var dev string
		var u quota.Usage
		if err := rows.Scan(&dev, &u.Down, &u.Up); err != nil {
			return nil, err
		}
		u.Day = day
		out[dev] = u
	}
	return out, rows.Err()
}

func (s *Store) AddEvent(kind, device, detail string) error {
	_, err := s.db.Exec(`INSERT INTO events(ts,kind,device,detail) VALUES(?,?,?,?)`,
		time.Now().UTC().Format(time.RFC3339), kind, device, detail)
	return err
}

func (s *Store) ListEvents(limit int) ([]Event, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT id,ts,kind,COALESCE(device,''),detail FROM events ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var ts string
		if err := rows.Scan(&e.ID, &ts, &e.Kind, &e.Device, &e.Detail); err != nil {
			return nil, err
		}
		e.TS, _ = time.Parse(time.RFC3339, ts)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) Prune(before time.Time) error {
	if _, err := s.db.Exec(`DELETE FROM events WHERE ts < ?`, before.UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM counters WHERE day < ?`, before.UTC().Format("2006-01-02")); err != nil {
		return err
	}
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Store) AddDomain(kind, domain string) error {
	_, err := s.db.Exec(`INSERT INTO domain_lists(kind,domain,created) VALUES(?,?,?)
ON CONFLICT(kind,domain) DO NOTHING`, kind, domain, time.Now().UTC().Format(time.RFC3339))
	return err
}

func (s *Store) RemoveDomain(kind, domain string) error {
	_, err := s.db.Exec(`DELETE FROM domain_lists WHERE kind=? AND domain=?`, kind, domain)
	return err
}

func (s *Store) ListDomains(kind string) ([]string, error) {
	rows, err := s.db.Query(`SELECT domain FROM domain_lists WHERE kind=? ORDER BY domain`, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
