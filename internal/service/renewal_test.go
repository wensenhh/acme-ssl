package service

import (
	"errors"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	acmecore "github.com/imkerbos/ACME-Console/internal/acme"
	"github.com/imkerbos/ACME-Console/internal/logger"
	"github.com/imkerbos/ACME-Console/internal/model"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

type fakeCertificateIssuer struct {
	db               *gorm.DB
	dnsOK            bool
	createRenewCalls int
	finalizeCalls    int
	finalizeErr      error
	skipChallenge    bool
}

func (f *fakeCertificateIssuer) CreateOrderWithOptions(certID uint, email string, domains []string, keyType string, keySize int, challengeType string, caEnv string) error {
	return nil
}

func (f *fakeCertificateIssuer) CreateRenewalOrderWithOptions(certID uint, email string, domains []string, keyType string, keySize int, challengeType string, caEnv string) error {
	f.createRenewCalls++
	orderExpiresAt := time.Now().Add(7 * 24 * time.Hour)
	if err := f.db.Model(&model.Certificate{}).Where("id = ?", certID).Updates(map[string]any{
		"order_url":        "https://acme.test/order/renewal",
		"order_expires_at": &orderExpiresAt,
	}).Error; err != nil {
		return err
	}
	if f.skipChallenge {
		return nil
	}

	challenge := model.Challenge{
		CertificateID: certID,
		Domain:        domains[0],
		Type:          challengeType,
		TXTHost:       "_acme-challenge." + domains[0],
		TXTValue:      "renewal-token",
		Status:        model.ChallengeStatusPending,
	}
	if challengeType == string(model.ChallengeTypeHTTP01) {
		challenge.HTTPPath = "/.well-known/acme-challenge/renewal-token"
		challenge.HTTPContent = "renewal-key-auth"
	}
	return f.db.Create(&challenge).Error
}

func (f *fakeCertificateIssuer) FinalizeOrder(certID uint) error {
	return nil
}

func (f *fakeCertificateIssuer) FinalizeRenewalOrder(certID uint) error {
	f.finalizeCalls++
	if f.finalizeErr != nil {
		return f.finalizeErr
	}

	issuedAt := time.Now()
	expiresAt := issuedAt.AddDate(0, 3, 0)
	return f.db.Model(&model.Certificate{}).Where("id = ?", certID).Updates(map[string]any{
		"status":        model.CertificateStatusReady,
		"cert_pem":      "renewed-cert-pem",
		"chain_pem":     "renewed-chain-pem",
		"serial_number": "renewed-serial",
		"fingerprint":   "renewed-fingerprint",
		"issued_at":     &issuedAt,
		"expires_at":    &expiresAt,
	}).Error
}

func (f *fakeCertificateIssuer) RetryOrder(certID uint) error {
	return nil
}

func (f *fakeCertificateIssuer) RevokeCertificate(certID uint) error {
	return nil
}

func (f *fakeCertificateIssuer) PreVerifyDNS(certID uint) ([]acmecore.DNSCheckResult, bool, error) {
	return []acmecore.DNSCheckResult{{
		Domain:        "example.com",
		TXTHost:       "_acme-challenge.example.com",
		ExpectedValue: "renewal-token",
		Matched:       f.dnsOK,
	}}, f.dnsOK, nil
}

func (f *fakeCertificateIssuer) GetCertificateBundle(certID uint, format DownloadFormat, password string) ([]byte, string, error) {
	return nil, "", nil
}

func newRenewalTestService(t *testing.T) (*gorm.DB, *RenewalService, *fakeCertificateIssuer) {
	t.Helper()
	logger.Log = zap.NewNop()
	logger.S = logger.Log.Sugar()

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	if err := db.AutoMigrate(&model.Setting{}, &model.Certificate{}, &model.Challenge{}, &model.RenewalLog{}); err != nil {
		t.Fatalf("migrate test database: %v", err)
	}
	if err := model.InitDefaultSettings(db); err != nil {
		t.Fatalf("init default settings: %v", err)
	}

	issuer := &fakeCertificateIssuer{db: db}
	certSvc := &CertificateService{
		db:      db,
		acmeSvc: NewAcmeShService(),
		legoSvc: issuer,
		useLego: true,
	}
	settingSvc := NewSettingService(db)
	renewalSvc := NewRenewalService(db, certSvc, nil, settingSvc)

	return db, renewalSvc, issuer
}

func createReadyRenewalCert(t *testing.T, db *gorm.DB, renewalStatus model.RenewalStatus, challengeType model.ChallengeType, expiresAt time.Time) model.Certificate {
	t.Helper()

	issuedAt := time.Now().AddDate(0, -2, 0)
	cert := model.Certificate{
		Name:            "renewal test cert",
		Email:           "admin@example.com",
		Domains:         `["example.com"]`,
		KeyType:         model.KeyTypeRSA,
		KeySize:         2048,
		IssueMode:       model.IssueModeCombined,
		ChallengeMode:   challengeType,
		CAEnv:           model.CAEnvStaging,
		Status:          model.CertificateStatusReady,
		CertPEM:         "old-cert-pem",
		KeyPEM:          "old-key-pem",
		SerialNumber:    "old-serial",
		Fingerprint:     "old-fingerprint",
		IssuedAt:        &issuedAt,
		ExpiresAt:       &expiresAt,
		AutoRenew:       true,
		RenewalStatus:   renewalStatus,
		RenewBeforeDays: 30,
	}
	if err := db.Create(&cert).Error; err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return cert
}

func getCertificate(t *testing.T, db *gorm.DB, id uint) model.Certificate {
	t.Helper()

	var cert model.Certificate
	if err := db.First(&cert, id).Error; err != nil {
		t.Fatalf("load certificate: %v", err)
	}
	return cert
}

func countRenewalLogs(t *testing.T, db *gorm.DB, certID uint, action, status string) int64 {
	t.Helper()

	var count int64
	if err := db.Model(&model.RenewalLog{}).
		Where("certificate_id = ? AND action = ? AND status = ?", certID, action, status).
		Count(&count).Error; err != nil {
		t.Fatalf("count renewal logs: %v", err)
	}
	return count
}

func TestRenewalService_CheckAndRenew_InitiatesEligibleCertificate(t *testing.T) {
	db, renewalSvc, issuer := newRenewalTestService(t)
	cert := createReadyRenewalCert(t, db, model.RenewalStatusIdle, model.ChallengeTypeDNS01, time.Now().AddDate(0, 0, 10))

	if err := renewalSvc.CheckAndRenew(); err != nil {
		t.Fatalf("CheckAndRenew() error = %v", err)
	}

	got := getCertificate(t, db, cert.ID)
	if got.Status != model.CertificateStatusReady {
		t.Fatalf("certificate status = %s, want %s", got.Status, model.CertificateStatusReady)
	}
	if got.RenewalStatus != model.RenewalStatusPending {
		t.Fatalf("renewal status = %s, want %s", got.RenewalStatus, model.RenewalStatusPending)
	}
	if got.LastRenewalAt == nil {
		t.Fatal("last_renewal_at should be set")
	}
	if issuer.createRenewCalls != 1 {
		t.Fatalf("CreateRenewalOrderWithOptions calls = %d, want 1", issuer.createRenewCalls)
	}
	if issuer.finalizeCalls != 0 {
		t.Fatalf("FinalizeRenewalOrder calls = %d, want 0", issuer.finalizeCalls)
	}
	if logs := countRenewalLogs(t, db, cert.ID, "initiated", "success"); logs != 1 {
		t.Fatalf("initiated success logs = %d, want 1", logs)
	}
}

func TestRenewalService_CheckAndRenew_CompletesDNSRenewal(t *testing.T) {
	db, renewalSvc, issuer := newRenewalTestService(t)
	oldExpiresAt := time.Now().AddDate(0, 0, 10)
	cert := createReadyRenewalCert(t, db, model.RenewalStatusDNSReady, model.ChallengeTypeDNS01, oldExpiresAt)
	issuer.dnsOK = true

	if err := renewalSvc.CheckAndRenew(); err != nil {
		t.Fatalf("CheckAndRenew() error = %v", err)
	}

	got := getCertificate(t, db, cert.ID)
	if got.RenewalStatus != model.RenewalStatusCompleted {
		t.Fatalf("renewal status = %s, want %s", got.RenewalStatus, model.RenewalStatusCompleted)
	}
	if got.RenewalAttempts != 0 {
		t.Fatalf("renewal attempts = %d, want 0", got.RenewalAttempts)
	}
	if got.CertPEM != "renewed-cert-pem" {
		t.Fatalf("cert_pem = %q, want renewed certificate", got.CertPEM)
	}
	if got.ExpiresAt == nil || !got.ExpiresAt.After(oldExpiresAt) {
		t.Fatalf("expires_at = %v, want after old expiry %v", got.ExpiresAt, oldExpiresAt)
	}
	if issuer.finalizeCalls != 1 {
		t.Fatalf("FinalizeRenewalOrder calls = %d, want 1", issuer.finalizeCalls)
	}
	if logs := countRenewalLogs(t, db, cert.ID, "completed", "success"); logs != 1 {
		t.Fatalf("completed success logs = %d, want 1", logs)
	}
}

func TestRenewalService_CheckAndRenew_FinalizesImmediatelyWhenNoValidationIsNeeded(t *testing.T) {
	db, renewalSvc, issuer := newRenewalTestService(t)
	oldExpiresAt := time.Now().AddDate(0, 0, 10)
	cert := createReadyRenewalCert(t, db, model.RenewalStatusIdle, model.ChallengeTypeDNS01, oldExpiresAt)
	issuer.skipChallenge = true

	if err := renewalSvc.CheckAndRenew(); err != nil {
		t.Fatalf("CheckAndRenew() error = %v", err)
	}

	got := getCertificate(t, db, cert.ID)
	if got.RenewalStatus != model.RenewalStatusCompleted {
		t.Fatalf("renewal status = %s, want %s", got.RenewalStatus, model.RenewalStatusCompleted)
	}
	if got.ExpiresAt == nil || !got.ExpiresAt.After(oldExpiresAt) {
		t.Fatalf("expires_at = %v, want after old expiry %v", got.ExpiresAt, oldExpiresAt)
	}
	if issuer.createRenewCalls != 1 {
		t.Fatalf("CreateRenewalOrderWithOptions calls = %d, want 1", issuer.createRenewCalls)
	}
	if issuer.finalizeCalls != 1 {
		t.Fatalf("FinalizeRenewalOrder calls = %d, want 1", issuer.finalizeCalls)
	}
	if logs := countRenewalLogs(t, db, cert.ID, "completed", "success"); logs != 1 {
		t.Fatalf("completed success logs = %d, want 1", logs)
	}
}

func TestRenewalService_TriggerRenewal_FinalizesImmediatelyWhenNoValidationIsNeeded(t *testing.T) {
	db, renewalSvc, issuer := newRenewalTestService(t)
	oldExpiresAt := time.Now().AddDate(0, 0, 45)
	cert := createReadyRenewalCert(t, db, model.RenewalStatusIdle, model.ChallengeTypeDNS01, oldExpiresAt)
	issuer.skipChallenge = true

	if err := renewalSvc.TriggerRenewal(cert.ID); err != nil {
		t.Fatalf("TriggerRenewal() error = %v", err)
	}

	got := getCertificate(t, db, cert.ID)
	if got.RenewalStatus != model.RenewalStatusCompleted {
		t.Fatalf("renewal status = %s, want %s", got.RenewalStatus, model.RenewalStatusCompleted)
	}
	if got.ExpiresAt == nil || !got.ExpiresAt.After(oldExpiresAt) {
		t.Fatalf("expires_at = %v, want after old expiry %v", got.ExpiresAt, oldExpiresAt)
	}
	if issuer.createRenewCalls != 1 {
		t.Fatalf("CreateRenewalOrderWithOptions calls = %d, want 1", issuer.createRenewCalls)
	}
	if issuer.finalizeCalls != 1 {
		t.Fatalf("FinalizeRenewalOrder calls = %d, want 1", issuer.finalizeCalls)
	}
	if logs := countRenewalLogs(t, db, cert.ID, "completed", "success"); logs != 1 {
		t.Fatalf("completed success logs = %d, want 1", logs)
	}
}

func TestRenewalService_CheckAndRenew_FinalizeFailureKeepsIssuedCertificateUsable(t *testing.T) {
	db, renewalSvc, issuer := newRenewalTestService(t)
	if err := renewalSvc.settingSvc.Set(model.SettingRenewalMaxAttempts, "1"); err != nil {
		t.Fatalf("set max attempts: %v", err)
	}
	cert := createReadyRenewalCert(t, db, model.RenewalStatusDNSReady, model.ChallengeTypeDNS01, time.Now().AddDate(0, 0, 10))
	issuer.finalizeErr = errors.New("ca validation failed")

	if err := renewalSvc.CheckAndRenew(); err != nil {
		t.Fatalf("CheckAndRenew() error = %v", err)
	}

	got := getCertificate(t, db, cert.ID)
	if got.Status != model.CertificateStatusReady {
		t.Fatalf("certificate status = %s, want %s", got.Status, model.CertificateStatusReady)
	}
	if got.CertPEM != "old-cert-pem" {
		t.Fatalf("cert_pem = %q, want old certificate to remain usable", got.CertPEM)
	}
	if got.RenewalStatus != model.RenewalStatusFailed {
		t.Fatalf("renewal status = %s, want %s", got.RenewalStatus, model.RenewalStatusFailed)
	}
	if got.RenewalAttempts != 1 {
		t.Fatalf("renewal attempts = %d, want 1", got.RenewalAttempts)
	}
	if logs := countRenewalLogs(t, db, cert.ID, "completed", "failed"); logs != 1 {
		t.Fatalf("completed failed logs = %d, want 1", logs)
	}
}

func TestRenewalService_ProcessPendingHTTPChallengeAfterGracePeriod(t *testing.T) {
	db, renewalSvc, _ := newRenewalTestService(t)
	cert := createReadyRenewalCert(t, db, model.RenewalStatusPending, model.ChallengeTypeHTTP01, time.Now().AddDate(0, 0, 10))
	lastRenewalAt := time.Now().Add(-6 * time.Minute)
	if err := db.Model(&model.Certificate{}).Where("id = ?", cert.ID).Update("last_renewal_at", &lastRenewalAt).Error; err != nil {
		t.Fatalf("set last renewal time: %v", err)
	}

	if err := renewalSvc.processPendingCertificates(); err != nil {
		t.Fatalf("processPendingCertificates() error = %v", err)
	}

	got := getCertificate(t, db, cert.ID)
	if got.RenewalStatus != model.RenewalStatusHTTPReady {
		t.Fatalf("renewal status = %s, want %s", got.RenewalStatus, model.RenewalStatusHTTPReady)
	}
	if logs := countRenewalLogs(t, db, cert.ID, "http_ready", "success"); logs != 1 {
		t.Fatalf("http_ready success logs = %d, want 1", logs)
	}
}

func TestRenewalService_TriggerRenewalRejectsInProgressOrder(t *testing.T) {
	db, renewalSvc, _ := newRenewalTestService(t)
	cert := createReadyRenewalCert(t, db, model.RenewalStatusPending, model.ChallengeTypeDNS01, time.Now().AddDate(0, 0, 10))

	err := renewalSvc.TriggerRenewal(cert.ID)
	if err == nil {
		t.Fatal("TriggerRenewal() error = nil, want in-progress renewal error")
	}
}
