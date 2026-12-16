package models

import "time"

type User struct {
	ID                int        `json:"id"`
	Username          string     `json:"username"`
	Email             string     `json:"email"`
	Password          string     `json:"password,omitempty"`
	PasswordHash      string     `json:"-"`
	Role              string     `json:"role"`
	TenantID          int        `json:"tenant_id"`
	IsPlatformAdmin   bool       `json:"is_platform_admin"`
	IsActive          bool       `json:"is_active"`
	InvitationPending bool       `json:"invitation_pending"`
	SessionVersion    int64      `json:"-"`
	LastLogin         *time.Time `json:"last_login"`
	CreatedAt         *time.Time `json:"created_at"`

	// Populated only by GetUserByUsernameOrEmail (the pre-auth lookup, via
	// the auth_find_user() SECURITY DEFINER function — see that function for
	// why: login can't know the tenant to scope a normal RLS'd query by
	// before it has identified the user).
	TotpEnabled       bool      `json:"-"`
	MFARequired       bool      `json:"-"`
	PasswordChangedAt time.Time `json:"-"`
}

func (u User) NeedsMFA(verified bool) bool {
	return u.MFARequired && (!u.TotpEnabled || !verified)
}
