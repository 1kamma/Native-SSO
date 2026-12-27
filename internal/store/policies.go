package store

import (
	"context"
	"fmt"
	"strings"

	"nativesso/internal/domain"
)

func (s *Store) ListAuthenticationPolicies(ctx context.Context) ([]domain.AuthenticationPolicy, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,priority,active,context,subject_kind,subject_value,requirement,max_age_minutes,created_at FROM authentication_policies ORDER BY priority,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []domain.AuthenticationPolicy
	for rows.Next() {
		var item domain.AuthenticationPolicy
		if err = rows.Scan(&item.ID, &item.Name, &item.Priority, &item.Active, &item.Context, &item.SubjectKind, &item.SubjectValue, &item.Requirement, &item.MaxAgeMinutes, &item.CreatedAt); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) CreateAuthenticationPolicy(ctx context.Context, actorID string, policy domain.AuthenticationPolicy, remote string) (domain.AuthenticationPolicy, error) {
	policy.Name = strings.TrimSpace(policy.Name)
	policy.Context = strings.ToLower(strings.TrimSpace(policy.Context))
	policy.SubjectKind = strings.ToLower(strings.TrimSpace(policy.SubjectKind))
	policy.SubjectValue = strings.TrimSpace(policy.SubjectValue)
	policy.Requirement = "mfa"
	if policy.Name == "" || len(policy.Name) > 100 {
		return domain.AuthenticationPolicy{}, fmt.Errorf("policy name must contain 1 to 100 characters")
	}
	if policy.Priority < 1 || policy.Priority > 10000 {
		return domain.AuthenticationPolicy{}, fmt.Errorf("priority must be between 1 and 10000")
	}
	if policy.Context != "login" && policy.Context != "oidc" && policy.Context != "admin" {
		return domain.AuthenticationPolicy{}, fmt.Errorf("invalid policy context")
	}
	if policy.SubjectKind != "all" && policy.SubjectKind != "administrator" && policy.SubjectKind != "permission" {
		return domain.AuthenticationPolicy{}, fmt.Errorf("invalid policy subject")
	}
	if policy.SubjectKind == "permission" && !allowedPermissions[policy.SubjectValue] {
		return domain.AuthenticationPolicy{}, fmt.Errorf("unknown policy permission")
	}
	if policy.SubjectKind != "permission" {
		policy.SubjectValue = ""
	}
	if policy.MaxAgeMinutes < 1 || policy.MaxAgeMinutes > 1440 {
		return domain.AuthenticationPolicy{}, fmt.Errorf("MFA maximum age must be between 1 and 1440 minutes")
	}
	if err := s.requirePolicySubject(ctx, policy.SubjectKind, policy.SubjectValue); err != nil {
		return domain.AuthenticationPolicy{}, err
	}
	id, err := randomUUID()
	if err != nil {
		return domain.AuthenticationPolicy{}, err
	}
	policy.ID = id
	policy.Active = true
	_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO authentication_policies(id,name,priority,active,context,subject_kind,subject_value,requirement,max_age_minutes) VALUES($1,$2,$3,true,$4,$5,$6,'mfa',$7)`), policy.ID, policy.Name, policy.Priority, policy.Context, policy.SubjectKind, policy.SubjectValue, policy.MaxAgeMinutes)
	if err != nil {
		return domain.AuthenticationPolicy{}, err
	}
	_ = s.Audit(ctx, actorID, "policy.created", remote, map[string]any{"policy_id": id, "context": policy.Context})
	return policy, nil
}

// requirePolicySubject keeps a policy about administrators, or about holders of a permission, in the hands of
// someone who is an administrator or holds that permission: a delegate could otherwise switch off the MFA
// requirement that protects people more privileged than themselves.
func (s *Store) requirePolicySubject(ctx context.Context, kind, value string) error {
	switch kind {
	case "administrator":
		return s.requireAdminActor(ctx)
	case "permission":
		return s.requireCoversPermissions(ctx, []string{value})
	}
	return nil
}

func (s *Store) SetAuthenticationPolicyActive(ctx context.Context, actorID, id string, active bool, remote string) error {
	var kind, value string
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT subject_kind,subject_value FROM authentication_policies WHERE id=$1`), id).Scan(&kind, &value); err != nil {
		return fmt.Errorf("authentication policy not found")
	}
	if err := s.requirePolicySubject(ctx, kind, value); err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE authentication_policies SET active=$1 WHERE id=$2`), active, id)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return fmt.Errorf("authentication policy not found")
	}
	return s.Audit(ctx, actorID, "policy.status_changed", remote, map[string]any{"policy_id": id, "active": active})
}

func (s *Store) EvaluateAuthenticationPolicy(ctx context.Context, userID, policyContext string) (domain.AuthenticationDecision, error) {
	policies, err := s.ListAuthenticationPolicies(ctx)
	if err != nil {
		return domain.AuthenticationDecision{}, err
	}
	var active bool
	if err = s.db.QueryRowContext(ctx, s.query(`SELECT active FROM users WHERE id=$1 AND active=true`), userID).Scan(&active); err != nil {
		return domain.AuthenticationDecision{}, err
	}
	admin, err := s.IsEffectiveAdmin(ctx, userID)
	if err != nil {
		return domain.AuthenticationDecision{}, err
	}
	decision := domain.AuthenticationDecision{}
	for _, policy := range policies {
		if !policy.Active || policy.Context != policyContext {
			continue
		}
		matches := policy.SubjectKind == "all" || (policy.SubjectKind == "administrator" && admin)
		if policy.SubjectKind == "permission" {
			matches, err = s.HasPermission(ctx, userID, policy.SubjectValue)
			if err != nil {
				return domain.AuthenticationDecision{}, err
			}
		}
		if !matches {
			continue
		}
		decision.RequireMFA = true
		if decision.MaxAgeMinutes == 0 || policy.MaxAgeMinutes < decision.MaxAgeMinutes {
			decision.MaxAgeMinutes = policy.MaxAgeMinutes
		}
	}
	return decision, nil
}
