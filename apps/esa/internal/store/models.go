package store

import "time"

// Models lists every table, in dependency order. Migrate passes this list
// to GORM AutoMigrate, so these structs are the only place the schema is defined.
func Models() []any {
	return []any{
		&Account{},
		&User{},
		&UserIdentity{},
		&Membership{},
		&Session{},
		&AuditEntry{},
		&AuditChain{},
		&AuditSink{},
		&RetentionRun{},
		&AccountKey{},
		&AccountLoginKey{},
		&Group{},
		&Server{},
		&ServerCredential{},
		&EnrollToken{},
		&ServerState{},
		&ProbeObservation{},
		&AgentCredential{}, &AgentTask{},
		&MetricSample{},
		&MetricHourly{},
		&Run{},
		&RunServer{},
		&FixPlan{},
		&AlertRule{},
		&Alert{},
		&SecurityIncident{},
		&IncidentEvent{},
		&HeldWarning{},
		&AccessIdentity{},
		&KeyBaselineVersion{},
		&ScanImport{},
		&KeyOccurrence{},
		&KeyLabel{},
		&KeyBaseline{},
		&AccessBaseline{},
		&ServerWatch{},
		&MaintenanceWindow{},
		&NotifyChannel{},
		&NotifyDelivery{},
		&RateWindow{},
		&SignInHit{},
		&JobLease{},
		&DatasetPolicy{},
		&IngestedRecovery{},
		&KeyException{},
		&VulnException{},
		&CertTarget{},
		&APIToken{},
		&Invite{},
		&ShareLink{},
		&GroupShare{},
		&Team{},
		&TeamMember{},
		&TeamGroup{},
		&AuthEmailToken{},
		&UserTOTP{},
		&RecoveryCode{},
		&PendingSignIn{},
	}
}

// RateWindow counts one action for one account during the current minute.
// Two control plane processes share the row, so each does not get its own quota.
type RateWindow struct {
	Key         string    `gorm:"primaryKey;size:80"`
	WindowStart time.Time `gorm:"not null"`
	N           int       `gorm:"not null"`
}

// JobLease is the right to run one background job. Until is when another
// process may take it. The holder renews it by claiming again.
type JobLease struct {
	Name   string    `gorm:"primaryKey;size:40"`
	Holder string    `gorm:"not null;size:40"`
	Until  time.Time `gorm:"not null"`
}

func (JobLease) TableName() string { return "job_leases" }

// SignInHit is one counted auth attempt: a failed password sign-in, a sign-up,
// or a mail send. Rows older than an hour are deleted. Every control plane
// process counts the same rows.
type SignInHit struct {
	ID  int64     `gorm:"primaryKey"`
	Key string    `gorm:"not null;size:300;index"`
	At  time.Time `gorm:"not null;index"`
}

// DatasetPolicy is how old a named backup dataset may be. It does not run
// a backup. A dataset with no policy is not current.
type DatasetPolicy struct {
	ID          int64     `gorm:"primaryKey"`
	AccountID   int64     `gorm:"not null;uniqueIndex:dataset_policies_account_name,priority:1"`
	Name        string    `gorm:"not null;size:80;uniqueIndex:dataset_policies_account_name,priority:2"`
	MaxAgeHours int       `gorm:"not null"`
	CreatedAt   time.Time `gorm:"not null"`

	Account Account `gorm:"constraint:OnDelete:CASCADE"`
}

// IngestedRecovery is one backup result sent to the API. A row is not
// updated. The same idempotency key returns the first row.
type IngestedRecovery struct {
	ID             int64  `gorm:"primaryKey"`
	AccountID      int64  `gorm:"not null;uniqueIndex:ingested_recovery_key,priority:1"`
	ServerID       int64  `gorm:"not null;index"`
	IdempotencyKey string `gorm:"not null;size:80;uniqueIndex:ingested_recovery_key,priority:2"`
	Dataset        string `gorm:"not null;size:80"`
	Tool           string `gorm:"not null;size:20"`
	Snapshot       string `gorm:"not null;default:'';size:80"`
	BackupState    string `gorm:"not null;size:20"`
	BackupAt       *time.Time
	CheckKind      string `gorm:"not null;default:'none';size:20"`
	CheckState     string `gorm:"not null;default:'unknown';size:20"`
	CheckAt        *time.Time
	RestoreState   string    `gorm:"not null;default:'not run';size:20"`
	SmokeState     string    `gorm:"not null;default:'not run';size:20"`
	ReceivedAt     time.Time `gorm:"not null"`

	Account Account `gorm:"constraint:OnDelete:CASCADE"`
	Server  Server  `gorm:"constraint:OnDelete:CASCADE"`
}

// KeyException says one fingerprint on one login is expected until Until.
// It does not remove the key and does not mean access was revoked.
type KeyException struct {
	ID          int64     `gorm:"primaryKey"`
	AccountID   int64     `gorm:"not null;index"`
	ServerID    int64     `gorm:"not null;uniqueIndex:key_exceptions_server_user_fp,priority:1"`
	User        string    `gorm:"not null;size:64;uniqueIndex:key_exceptions_server_user_fp,priority:2"`
	Fingerprint string    `gorm:"not null;size:120;uniqueIndex:key_exceptions_server_user_fp,priority:3"`
	Until       time.Time `gorm:"not null"`
	Reason      string    `gorm:"not null;size:200"`
	CreatedAt   time.Time `gorm:"not null"`

	Account Account `gorm:"constraint:OnDelete:CASCADE"`
	Server  Server  `gorm:"constraint:OnDelete:CASCADE"`
}

// VulnException sets one advisory for one package aside until Until.
// The match stays in the scan. An exception is not a fix.
type VulnException struct {
	ID         int64     `gorm:"primaryKey"`
	AccountID  int64     `gorm:"not null;index"`
	ServerID   int64     `gorm:"not null;uniqueIndex:vuln_exceptions_key,priority:1"`
	AdvisoryID string    `gorm:"not null;size:40;uniqueIndex:vuln_exceptions_key,priority:2"`
	Package    string    `gorm:"not null;size:80;uniqueIndex:vuln_exceptions_key,priority:3"`
	Until      time.Time `gorm:"not null"`
	Reason     string    `gorm:"not null;size:200"`
	CreatedAt  time.Time `gorm:"not null"`

	Account Account `gorm:"constraint:OnDelete:CASCADE"`
	Server  Server  `gorm:"constraint:OnDelete:CASCADE"`
}

// Every server, group, and run belongs to one account.
type Account struct {
	ID   int64  `gorm:"primaryKey"`
	Name string `gorm:"not null;size:200"`
	// PersonalOf is the user whose private space this is. It is NULL for
	// an organization. Each user has exactly one personal space, and it
	// never has other members.
	PersonalOf *int64    `gorm:"uniqueIndex"`
	CreatedAt  time.Time `gorm:"not null"`
	// Display names of the two built-in teams of an organization: the
	// members with the admin role and those with the viewer role.
	AdminTeamName  string `gorm:"not null;size:100;default:'Admins'"`
	ViewerTeamName string `gorm:"not null;size:100;default:'Viewers'"`
	// DigestAt is when the Monday summary was last sent for this space.
	DigestAt *time.Time
	// WarningDelivery is "immediate" (each warning is sent on its own) or
	// "daily" (warnings wait for one summary at WarningHour in
	// WarningTimezone). Critical notices are always sent at once.
	WarningDelivery string `gorm:"not null;default:'immediate';check:accounts_warning_delivery_check,warning_delivery IN ('immediate','daily')"`
	WarningHour     int    `gorm:"not null;default:8"`
	WarningTimezone string `gorm:"not null;default:'UTC'"`
	// WarningDigestAt is when the last daily warning summary was claimed.
	WarningDigestAt *time.Time
	// RequireTwoFactor stops members without two-factor sign-in from
	// acting in this organization. A personal space never sets it.
	RequireTwoFactor bool `gorm:"not null;default:false"`
	// MCPWrites lets requests through MCP, and requests with a token made
	// for MCP, change things in this account. Off unless an owner turns it on.
	MCPWrites bool `gorm:"not null;default:false"`

	PersonalUser *User `gorm:"foreignKey:PersonalOf;constraint:OnDelete:CASCADE"`
}

// Personal reports whether the account is a user's private space.
func (a Account) Personal() bool { return a.PersonalOf != nil }

// User is a person who signed in through the identity provider.
type User struct {
	ID      int64  `gorm:"primaryKey"`
	Issuer  string `gorm:"not null;uniqueIndex:users_issuer_subject_key,priority:1"`
	Subject string `gorm:"not null;uniqueIndex:users_issuer_subject_key,priority:2"`
	Email   string `gorm:"not null;default:''"`
	Name    string `gorm:"not null;default:''"`
	// PasswordHash is set when the person can sign in with a password.
	// A Google user can gain one later; it stays on this same row.
	PasswordHash string `gorm:"not null;default:''" json:"-"`
	// EmailConfirmed is true once a password account has opened its
	// confirmation link, or a provider has verified the address.
	// Existing rows default to true.
	EmailConfirmed bool      `gorm:"not null;default:true"`
	CreatedAt      time.Time `gorm:"not null"`
	LastLoginAt    time.Time `gorm:"not null"`
}

// UserIdentity is one way a person signs in. The user row keeps the issuer
// and subject from the first sign-in. A later Google sign-in with the same
// verified email adds a row here and joins that user instead of creating
// another account.
type UserIdentity struct {
	ID        int64     `gorm:"primaryKey"`
	UserID    int64     `gorm:"not null;index"`
	Issuer    string    `gorm:"not null;uniqueIndex:user_identities_issuer_subject_key,priority:1"`
	Subject   string    `gorm:"not null;uniqueIndex:user_identities_issuer_subject_key,priority:2"`
	CreatedAt time.Time `gorm:"not null"`

	User User `gorm:"constraint:OnDelete:CASCADE"`
}

// AuthEmailToken is a single-use confirmation or password-reset link.
// Only the hash of the token is stored.
type AuthEmailToken struct {
	ID        int64  `gorm:"primaryKey"`
	TokenHash []byte `gorm:"not null;uniqueIndex"`
	UserID    int64  `gorm:"not null;index"`
	Purpose   string `gorm:"not null;size:16;check:auth_email_tokens_purpose_check,purpose IN ('confirm','reset')"`
	// PasswordHash is set when the link adds a password to an account that
	// already signed in with a provider. It is applied once, when the link
	// is opened, and is never returned.
	PasswordHash string    `gorm:"not null;default:''" json:"-"`
	ExpiresAt    time.Time `gorm:"not null;index"`
	CreatedAt    time.Time `gorm:"not null"`

	User User `gorm:"constraint:OnDelete:CASCADE"`
}

// UserTOTP is a user's authenticator app secret, sealed with the master key
// under the context "totp:<user id>". EnabledAt is nil until the user has
// confirmed a code; until then sign-in does not ask for one. LastStep is the
// last time step a code was accepted for, so a code cannot be used twice.
type UserTOTP struct {
	UserID    int64  `gorm:"primaryKey;autoIncrement:false"`
	SecretEnc string `gorm:"not null" json:"-"`
	EnabledAt *time.Time
	LastStep  int64     `gorm:"not null;default:0"`
	CreatedAt time.Time `gorm:"not null"`

	User User `gorm:"constraint:OnDelete:CASCADE"`
}

func (UserTOTP) TableName() string { return "user_totps" }

// RecoveryCode is one single-use code that stands in for an authenticator
// app code. Only the SHA-256 of the code is stored.
type RecoveryCode struct {
	ID        int64  `gorm:"primaryKey"`
	UserID    int64  `gorm:"not null;index"`
	CodeHash  []byte `gorm:"not null;uniqueIndex" json:"-"`
	UsedAt    *time.Time
	CreatedAt time.Time `gorm:"not null"`

	User User `gorm:"constraint:OnDelete:CASCADE"`
}

// PendingSignIn is a browser that passed the first sign-in step (password or
// provider) and still has to enter a two-factor code. It is not a session:
// nothing under /api accepts it. TokenHash is the SHA-256 of its cookie.
type PendingSignIn struct {
	TokenHash []byte    `gorm:"primaryKey"`
	UserID    int64     `gorm:"not null;index"`
	AccountID int64     `gorm:"not null"`
	ReturnTo  string    `gorm:"not null;default:''"`
	CreatedAt time.Time `gorm:"not null"`
	ExpiresAt time.Time `gorm:"not null;index"`

	User    User    `gorm:"constraint:OnDelete:CASCADE"`
	Account Account `gorm:"constraint:OnDelete:CASCADE"`
}

// Membership is a user's role in an account.
type Membership struct {
	AccountID int64     `gorm:"primaryKey;autoIncrement:false"`
	UserID    int64     `gorm:"primaryKey;autoIncrement:false;index"`
	Role      string    `gorm:"not null;check:memberships_role_check,role IN ('owner','admin','viewer')"`
	CreatedAt time.Time `gorm:"not null"`

	Account Account `gorm:"constraint:OnDelete:CASCADE"`
	User    User    `gorm:"constraint:OnDelete:CASCADE"`
}

// Session is a signed-in browser. TokenHash is the SHA-256 of the cookie
// value; the token itself is never stored.
type Session struct {
	TokenHash  []byte    `gorm:"primaryKey"`
	UserID     int64     `gorm:"not null;index"`
	AccountID  int64     `gorm:"not null"`
	CreatedAt  time.Time `gorm:"not null"`
	LastSeenAt time.Time `gorm:"not null"`
	ExpiresAt  time.Time `gorm:"not null;index"`

	User    User    `gorm:"constraint:OnDelete:CASCADE"`
	Account Account `gorm:"constraint:OnDelete:CASCADE"`
}

// AuditEntry records who did what, from which front door.
type AuditEntry struct {
	ID        int64  `gorm:"primaryKey"`
	AccountID *int64 `gorm:"index:audit_log_account_time,priority:1"`
	UserID    *int64 `gorm:"index"`
	Action    string `gorm:"not null"`
	Target    string `gorm:"not null;default:''"`
	Detail    string `gorm:"type:jsonb;not null;default:'{}'"`
	Source    string `gorm:"not null;check:audit_log_source_check,source IN ('web','api','mcp','system')"`
	// audit_log_created_at lets the prune find old rows without a full scan.
	CreatedAt time.Time `gorm:"not null;index:audit_log_account_time,priority:2,sort:desc;index:audit_log_created_at"`
	// PrevHash and Hash chain the rows of one account (see audit_chain.go).
	// Rows written before the chain existed, and rows with no account, have
	// neither. HashVersion names the encoding; 0 means not hashed.
	PrevHash    []byte
	Hash        []byte
	HashVersion int16 `gorm:"not null;default:0"`

	Account *Account `gorm:"constraint:OnDelete:CASCADE"`
	User    *User    `gorm:"constraint:OnDelete:SET NULL"`
}

// AuditChain is the head of one account's audit hash chain. Writers lock
// this row, so entries of one account are chained one at a time.
type AuditChain struct {
	AccountID int64 `gorm:"primaryKey;autoIncrement:false"`
	LastID    int64 `gorm:"not null;default:0"`
	LastHash  []byte
	LastAt    time.Time `gorm:"not null"`

	Account Account `gorm:"constraint:OnDelete:CASCADE"`
}

// TableName keeps the table name singular, as "audit_log" reads better than "audit_entries".
func (AuditEntry) TableName() string { return "audit_log" }

// RetentionRun records one install-wide prune. It is not an audit row, so the
// same run cannot delete its own ledger entry.
type RetentionRun struct {
	ID        int64     `gorm:"primaryKey"`
	Kind      string    `gorm:"not null"`
	Cutoff    time.Time `gorm:"not null"`
	Eligible  int64     `gorm:"not null"`
	Deleted   int64     `gorm:"not null"`
	CreatedAt time.Time `gorm:"not null"`
}

// OptionalID turns 0 into NULL for optional foreign keys.
func OptionalID(id int64) *int64 {
	if id == 0 {
		return nil
	}
	return &id
}
