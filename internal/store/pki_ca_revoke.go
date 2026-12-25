package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"nativesso/internal/pki"
)

// caRevokedProfile marks the pki_certificates row that records a revoked subordinate CA certificate.
const caRevokedProfile = "(CA certificate)"

// RevokeCA revokes a subordinate CA's certificate under its issuer (CR-2). The certificate is recorded as a revoked
// certificate of the parent CA, so the parent's CRL lists its serial and the parent's OCSP answers "revoked" with no
// further code. The CA is also retired, and neither it nor anything below it can issue or be issued from again.
// A root CA has no issuer to list it: remove it from the trust stores instead.
func (s *Store) RevokeCA(ctx context.Context, actorID, id, reason, remote string) error {
	code, ok := pki.Reasons[reason]
	if !ok {
		return fmt.Errorf("unknown revocation reason %q", reason)
	}
	row, err := s.loadCARow(ctx, id)
	if err != nil {
		return err
	}
	if row.ParentID == "" {
		return fmt.Errorf("a root CA is not listed on any CRL: remove it from the trust stores instead")
	}
	cert, err := pki.ParseCertPEM(row.CertPEM)
	if err != nil {
		return err
	}
	serial := cert.SerialNumber.Text(16)
	var existing int
	if err = s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM pki_certificates WHERE ca_id=$1 AND serial=$2`), row.ParentID, serial).Scan(&existing); err != nil {
		return err
	}
	if existing > 0 {
		return fmt.Errorf("the CA certificate is already revoked")
	}
	certID, err := randomUUID()
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO pki_certificates(id,ca_id,serial,subject,sans,profile_name,not_before,not_after,cert_pem,status,revoked_at,revocation_reason,requester_id,approver_id,request_id) VALUES($1,$2,$3,$4,'',$5,$6,$7,$8,'revoked',$9,$10,'','','')`),
		certID, row.ParentID, serial, cert.Subject.String(), caRevokedProfile, cert.NotBefore.UTC(), cert.NotAfter.UTC(), row.CertPEM, time.Now().UTC(), code); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, s.query(`UPDATE pki_cas SET status='retired' WHERE id=$1`), id); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "pki.ca_revoked", remote, map[string]any{"ca_id": id, "reason": reason, "serial": serial})
}

// caChainRevoked reports whether the CA, or any CA above it, has had its certificate revoked.
func (s *Store) caChainRevoked(ctx context.Context, id string) (bool, error) {
	for depth := 0; id != "" && depth < 16; depth++ {
		row, err := s.loadCARow(ctx, id)
		if err != nil {
			return false, err
		}
		if row.ParentID == "" {
			return false, nil
		}
		cert, err := pki.ParseCertPEM(row.CertPEM)
		if err != nil {
			return false, err
		}
		var n int
		if err = s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM pki_certificates WHERE ca_id=$1 AND serial=$2 AND status='revoked'`), row.ParentID, cert.SerialNumber.Text(16)).Scan(&n); err != nil {
			return false, err
		}
		if n > 0 {
			return true, nil
		}
		id = row.ParentID
	}
	return false, nil
}

// parseCAStatus splits "revoked:<reason>" from the plain statuses.
func parseCAStatus(status string) (plain, reason string) {
	if r, ok := strings.CutPrefix(status, "revoked:"); ok {
		return "revoked", r
	}
	return status, ""
}
