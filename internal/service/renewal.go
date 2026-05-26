package service

import (
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/imkerbos/ACME-Console/internal/logger"
	"github.com/imkerbos/ACME-Console/internal/model"
	"gorm.io/gorm"
)

// RenewalService handles certificate auto-renewal logic
type RenewalService struct {
	db              *gorm.DB
	certSvc         *CertificateService
	notificationSvc *NotificationService
	settingSvc      *SettingService
}

// NewRenewalService creates a new RenewalService
func NewRenewalService(db *gorm.DB, certSvc *CertificateService, notificationSvc *NotificationService, settingSvc *SettingService) *RenewalService {
	return &RenewalService{
		db:              db,
		certSvc:         certSvc,
		notificationSvc: notificationSvc,
		settingSvc:      settingSvc,
	}
}

// CheckAndRenew is the main entry point called by the scheduler every 6 hours.
// It processes certificates through the renewal state machine.
func (s *RenewalService) CheckAndRenew() error {
	if !s.isRenewalEnabled() {
		logger.Info("Certificate renewal is disabled globally")
		return nil
	}

	maxAttempts := s.getMaxAttempts()

	// 1. idle + about to expire → initiate renewal
	if err := s.processIdleCertificates(); err != nil {
		logger.Error("Failed to process idle certificates", logger.Err(err))
	}

	// 2. pending → check DNS
	if err := s.processPendingCertificates(); err != nil {
		logger.Error("Failed to process pending certificates", logger.Err(err))
	}

	// 3. verified/ready challenge → finalize
	if err := s.processDNSReadyCertificates(); err != nil {
		logger.Error("Failed to process renewal-ready certificates", logger.Err(err))
	}

	// 4. failed + attempts < max → reset to idle for retry
	if err := s.processFailedCertificates(maxAttempts); err != nil {
		logger.Error("Failed to process failed certificates", logger.Err(err))
	}

	return nil
}

// processIdleCertificates finds certificates that are eligible for a new
// renewal cycle and expiring within renew_before_days.
func (s *RenewalService) processIdleCertificates() error {
	var certs []model.Certificate
	now := time.Now()

	if err := s.db.Where(
		"auto_renew = ? AND renewal_status IN ? AND status = ? AND expires_at IS NOT NULL AND expires_at <= ?",
		true, []model.RenewalStatus{model.RenewalStatusIdle, model.RenewalStatusCompleted}, model.CertificateStatusReady,
		now.AddDate(0, 0, 90), // broad filter, we check renew_before_days per cert
	).Find(&certs).Error; err != nil {
		return fmt.Errorf("failed to query idle certificates: %w", err)
	}

	for _, cert := range certs {
		if cert.ExpiresAt == nil {
			continue
		}
		daysUntilExpiry := int(time.Until(*cert.ExpiresAt).Hours() / 24)
		renewDays := cert.RenewBeforeDays
		if renewDays <= 0 {
			renewDays = 30
		}
		if daysUntilExpiry > renewDays {
			continue
		}

		logger.Info("Initiating renewal for certificate",
			logger.Uint("cert_id", cert.ID),
			logger.Int("days_until_expiry", daysUntilExpiry),
		)

		if err := s.initiateRenewal(&cert); err != nil {
			logger.Error("Failed to initiate renewal",
				logger.Uint("cert_id", cert.ID),
				logger.Err(err),
			)
			s.logRenewal(cert.ID, "initiated", "failed", err.Error(), cert.ExpiresAt, nil)
		}
	}

	return nil
}

// initiateRenewal creates a new ACME order for the certificate, generating new challenges.
// The certificate's main Status stays "ready" so it remains usable during renewal.
func (s *RenewalService) initiateRenewal(cert *model.Certificate) error {
	var domains []string
	if err := json.Unmarshal([]byte(cert.Domains), &domains); err != nil {
		return fmt.Errorf("failed to parse domains: %w", err)
	}

	// Call existing CreateOrder to generate new challenges
	if s.certSvc.useLego && s.certSvc.legoSvc != nil {
		if err := s.certSvc.legoSvc.CreateRenewalOrderWithOptions(cert.ID, cert.Email, domains, string(cert.KeyType), cert.KeySize, string(cert.ChallengeMode), string(cert.CAEnv)); err != nil {
			s.updateRenewalStatus(cert.ID, model.RenewalStatusFailed, true)
			return fmt.Errorf("failed to create renewal order: %w", err)
		}
	} else {
		return fmt.Errorf("lego service not available, cannot renew")
	}

	now := time.Now()
	renewalStatus := model.RenewalStatusPending
	pendingChallenges := s.pendingChallengeCount(cert.ID)
	message := "Renewal order created, waiting for DNS update"
	if cert.ChallengeMode == model.ChallengeTypeHTTP01 {
		message = "Renewal order created, waiting for HTTP challenge file deployment"
	}
	if pendingChallenges == 0 {
		// The CA may reuse still-valid authorizations for the same account.
		// In that case no new validation material is needed and the order can
		// proceed directly to the finalize phase.
		renewalStatus = model.RenewalStatusDNSReady
		if cert.ChallengeMode == model.ChallengeTypeHTTP01 {
			renewalStatus = model.RenewalStatusHTTPReady
		}
		message = "Renewal order created; existing ACME authorization is still valid"
	}

	s.db.Model(cert).Updates(map[string]any{
		"renewal_status":  renewalStatus,
		"last_renewal_at": &now,
	})

	s.logRenewal(cert.ID, "initiated", "success", message, cert.ExpiresAt, nil)

	if pendingChallenges > 0 {
		// Send notification with new TXT/HTTP validation material.
		s.sendRenewalNotification(cert.ID, "renewal_started")
	}

	return nil
}

func (s *RenewalService) pendingChallengeCount(certID uint) int64 {
	var count int64
	if err := s.db.Model(&model.Challenge{}).
		Where("certificate_id = ? AND status = ?", certID, model.ChallengeStatusPending).
		Count(&count).Error; err != nil {
		logger.Error("Failed to count renewal challenges", logger.Uint("cert_id", certID), logger.Err(err))
		return 0
	}
	return count
}

// processPendingCertificates checks DNS for certificates waiting on TXT record updates.
// If DNS matches, advances to dns_ready. If pending > 7 days, resets to idle.
func (s *RenewalService) processPendingCertificates() error {
	var certs []model.Certificate
	if err := s.db.Where(
		"auto_renew = ? AND renewal_status = ?",
		true, model.RenewalStatusPending,
	).Find(&certs).Error; err != nil {
		return fmt.Errorf("failed to query pending certificates: %w", err)
	}

	for _, cert := range certs {
		// Check if order has expired (use actual order_expires_at if available, fallback to 7 days from last_renewal_at)
		orderExpired := false
		if cert.OrderExpiresAt != nil {
			orderExpired = time.Now().After(*cert.OrderExpiresAt)
		} else if cert.LastRenewalAt != nil {
			orderExpired = time.Since(*cert.LastRenewalAt) > 7*24*time.Hour
		}

		if orderExpired {
			logger.Info("Renewal order expired, resetting",
				logger.Uint("cert_id", cert.ID),
			)
			s.updateRenewalStatus(cert.ID, model.RenewalStatusIdle, false)
			s.logRenewal(cert.ID, "reset", "success", "Order expired, will retry with new order", cert.ExpiresAt, nil)
			continue
		}

		if cert.ChallengeMode == model.ChallengeTypeHTTP01 {
			// HTTP-01 cannot be observed from DNS. Leave one scheduler cycle
			// for the user/deployment to publish the challenge file, then ask
			// the CA to validate it in the finalize phase.
			if cert.LastRenewalAt != nil && time.Since(*cert.LastRenewalAt) < 5*time.Minute {
				continue
			}
			s.updateRenewalStatus(cert.ID, model.RenewalStatusHTTPReady, false)
			s.logRenewal(cert.ID, "http_ready", "success", "HTTP challenge is ready for CA validation attempt", cert.ExpiresAt, nil)
			continue
		}

		// Check DNS using existing PreVerifyDNS.
		_, allOK, err := s.certSvc.PreVerifyDNS(cert.ID)
		if err != nil {
			logger.Error("Failed to pre-verify DNS for renewal",
				logger.Uint("cert_id", cert.ID),
				logger.Err(err),
			)
			continue
		}

		if allOK {
			logger.Info("DNS verified for renewal, advancing to dns_ready",
				logger.Uint("cert_id", cert.ID),
			)
			s.updateRenewalStatus(cert.ID, model.RenewalStatusDNSReady, false)
			s.logRenewal(cert.ID, "dns_ready", "success", "DNS records verified", cert.ExpiresAt, nil)
		}
	}

	return nil
}

// processDNSReadyCertificates finalizes certificates whose challenge can be sent to the CA.
func (s *RenewalService) processDNSReadyCertificates() error {
	var certs []model.Certificate
	if err := s.db.Where(
		"auto_renew = ? AND renewal_status IN ?",
		true, []model.RenewalStatus{model.RenewalStatusDNSReady, model.RenewalStatusHTTPReady},
	).Find(&certs).Error; err != nil {
		return fmt.Errorf("failed to query dns_ready certificates: %w", err)
	}

	for _, cert := range certs {
		if err := s.finalizeRenewalCertificate(cert); err != nil {
			logger.Error("Failed to process renewal-ready certificate", logger.Uint("cert_id", cert.ID), logger.Err(err))
		}
	}

	return nil
}

func (s *RenewalService) finalizeRenewalCertificate(cert model.Certificate) error {
	oldExpiresAt := cert.ExpiresAt

	if !s.certSvc.useLego || s.certSvc.legoSvc == nil {
		s.updateRenewalStatus(cert.ID, model.RenewalStatusFailed, true)
		s.logRenewal(cert.ID, "completed", "failed", "lego service not available", oldExpiresAt, nil)
		return fmt.Errorf("lego service not available")
	}

	if err := s.certSvc.legoSvc.FinalizeRenewalOrder(cert.ID); err != nil {
		logger.Error("Failed to finalize renewal",
			logger.Uint("cert_id", cert.ID), logger.Err(err),
		)
		s.updateRenewalStatus(cert.ID, model.RenewalStatusFailed, true)
		s.logRenewal(cert.ID, "completed", "failed", err.Error(), oldExpiresAt, nil)
		s.sendRenewalNotification(cert.ID, "renewal_failed")
		return err
	}

	renewed, err := s.certSvc.GetByID(cert.ID)
	if err != nil {
		logger.Error("Failed to reload renewed cert", logger.Err(err))
		return err
	}

	if err := s.db.Model(&model.Certificate{}).Where("id = ?", cert.ID).Updates(map[string]any{
		"renewal_status":   model.RenewalStatusCompleted,
		"renewal_attempts": 0,
	}).Error; err != nil {
		return err
	}

	s.logRenewal(cert.ID, "completed", "success", "Certificate renewed", oldExpiresAt, renewed.ExpiresAt)
	s.sendRenewalNotification(cert.ID, "renewal_completed")
	logger.Info("Certificate renewed successfully", logger.Uint("cert_id", cert.ID))
	return nil
}

// processFailedCertificates resets failed certificates to idle if under max attempts.
func (s *RenewalService) processFailedCertificates(maxAttempts int) error {
	var certs []model.Certificate
	if err := s.db.Where(
		"auto_renew = ? AND renewal_status = ? AND renewal_attempts < ?",
		true, model.RenewalStatusFailed, maxAttempts,
	).Find(&certs).Error; err != nil {
		return fmt.Errorf("failed to query failed certificates: %w", err)
	}

	for _, cert := range certs {
		logger.Info("Resetting failed renewal for retry",
			logger.Uint("cert_id", cert.ID),
			logger.Int("attempts", cert.RenewalAttempts),
		)
		s.updateRenewalStatus(cert.ID, model.RenewalStatusIdle, false)
		s.logRenewal(cert.ID, "reset", "success",
			fmt.Sprintf("Reset for retry (attempt %d/%d)", cert.RenewalAttempts, maxAttempts),
			cert.ExpiresAt, nil)
	}

	return nil
}

// updateRenewalStatus updates the renewal_status and optionally increments attempts.
func (s *RenewalService) updateRenewalStatus(certID uint, status model.RenewalStatus, incrementAttempts bool) {
	updates := map[string]any{"renewal_status": status}
	if incrementAttempts {
		s.db.Model(&model.Certificate{}).Where("id = ?", certID).
			Update("renewal_attempts", gorm.Expr("renewal_attempts + 1"))
	}
	s.db.Model(&model.Certificate{}).Where("id = ?", certID).Updates(updates)
}

// logRenewal creates a RenewalLog entry.
func (s *RenewalService) logRenewal(certID uint, action, status, message string, oldExpires, newExpires *time.Time) {
	entry := model.RenewalLog{
		CertificateID: certID,
		Action:        action,
		Status:        status,
		Message:       message,
		OldExpiresAt:  oldExpires,
		NewExpiresAt:  newExpires,
	}
	if err := s.db.Create(&entry).Error; err != nil {
		logger.Error("Failed to create renewal log", logger.Err(err))
	}
}

// sendRenewalNotification sends a renewal-related notification.
func (s *RenewalService) sendRenewalNotification(certID uint, eventType string) {
	if s.notificationSvc == nil {
		return
	}
	s.notificationSvc.SendRenewalNotification(certID, eventType)
}

// isRenewalEnabled checks the global renewal.enabled setting.
func (s *RenewalService) isRenewalEnabled() bool {
	val := s.settingSvc.Get(model.SettingRenewalEnabled)
	if val == "" {
		return true
	}
	return val == "true"
}

// getMaxAttempts reads the renewal.max_attempts setting.
func (s *RenewalService) getMaxAttempts() int {
	val := s.settingSvc.Get(model.SettingRenewalMaxAttempts)
	if val == "" {
		return 3
	}
	n, err := strconv.Atoi(val)
	if err != nil {
		return 3
	}
	return n
}

// TriggerRenewal manually triggers renewal for a specific certificate.
func (s *RenewalService) TriggerRenewal(certID uint) error {
	var cert model.Certificate
	if err := s.db.First(&cert, certID).Error; err != nil {
		return fmt.Errorf("certificate not found: %w", err)
	}

	if cert.Status != model.CertificateStatusReady {
		return fmt.Errorf("certificate is not in ready status")
	}
	if cert.RenewalStatus == model.RenewalStatusPending ||
		cert.RenewalStatus == model.RenewalStatusDNSReady ||
		cert.RenewalStatus == model.RenewalStatusHTTPReady {
		return fmt.Errorf("a renewal order is already in progress")
	}

	if err := s.db.Model(&cert).Updates(map[string]any{
		"renewal_status":   model.RenewalStatusIdle,
		"renewal_attempts": 0,
		"auto_renew":       true,
	}).Error; err != nil {
		return fmt.Errorf("failed to prepare renewal: %w", err)
	}

	if err := s.initiateRenewal(&cert); err != nil {
		return err
	}

	var renewedOrder model.Certificate
	if err := s.db.First(&renewedOrder, certID).Error; err != nil {
		return fmt.Errorf("failed to reload renewal order: %w", err)
	}
	if renewedOrder.RenewalStatus == model.RenewalStatusDNSReady ||
		renewedOrder.RenewalStatus == model.RenewalStatusHTTPReady {
		return s.finalizeRenewalCertificate(renewedOrder)
	}

	return nil
}
