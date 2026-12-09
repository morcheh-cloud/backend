package api

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/morche/backend/internal/auth"
	"github.com/morche/backend/internal/database/sqlc"
)

// Two-step sign-in: after the password, someone with an authenticator app set
// up gives its code (or a one-time recovery code). Between the two steps the
// browser holds only a short-lived HttpOnly cookie naming the attempt; the
// attempt itself lives in Redis.

const (
	twoFactorCookie = "morche_2fa"
	twoFactorTTL    = 5 * time.Minute
	// Wrong codes allowed for one attempt before it has to start over.
	twoFactorTries = 5
	// And per account in 15 minutes, across attempts.
	twoFactorUserTries = 15
	totpIssuer         = "Morche"
)

// Rules for who has to use it (app_settings.require_two_factor).
const (
	requireOff      = "off"
	requireAdmins   = "admins"
	requireEveryone = "everyone"
)

// mustSetUpTwoFactor says whether u may do nothing until they turn it on.
func (a *authz) mustSetUpTwoFactor(u sqlc.User) bool {
	return u.TotpEnabledAt == nil && u.Status == "active" && a.requiredFor(u)
}

// panelUser is toPanelUser plus what depends on the panel's settings.
func (a *authz) panelUser(u sqlc.User) PanelUser {
	p := toPanelUser(u)
	p.MustSetUpTwoFactor = a.mustSetUpTwoFactor(u)
	return p
}

// twoFactorChallenge is one sign-in waiting for its code.
type twoFactorChallenge struct {
	user     uuid.UUID
	remember bool
	stamp    string
}

// accountStamp changes when the password or the second step does (changed,
// reset by an admin, turned off, moved): a waiting attempt then starts over.
func accountStamp(u sqlc.User) string {
	enabled := ""
	if u.TotpEnabledAt != nil {
		enabled = u.TotpEnabledAt.UTC().Format(time.RFC3339Nano)
	}
	return hex.EncodeToString(auth.HashToken(u.PasswordHash + "|" + enabled))[:32]
}

func challengeKey(token string) string {
	return "2fa:challenge:" + hex.EncodeToString(auth.HashToken(token))
}

// startChallenge remembers a sign-in whose password was right and returns
// the cookie that names it.
func (a *authz) startChallenge(ctx context.Context, u sqlc.User, remember bool) (http.Cookie, error) {
	token, _, err := auth.NewToken()
	if err != nil {
		return http.Cookie{}, err
	}
	flag := ""
	if remember {
		flag = "remember"
	}
	v := u.ID.String() + "|" + flag + "|" + accountStamp(u)
	if err := a.rdb.Client.Set(ctx, challengeKey(token), v, twoFactorTTL).Err(); err != nil {
		return http.Cookie{}, err
	}
	c := a.cookie(token)
	c.Name = twoFactorCookie
	c.MaxAge = int(twoFactorTTL.Seconds())
	return c, nil
}

func (a *authz) readChallenge(ctx context.Context, token string) (twoFactorChallenge, bool) {
	if token == "" {
		return twoFactorChallenge{}, false
	}
	v, err := a.rdb.Client.Get(ctx, challengeKey(token)).Result()
	if err != nil {
		return twoFactorChallenge{}, false
	}
	parts := strings.Split(v, "|")
	if len(parts) != 3 {
		return twoFactorChallenge{}, false
	}
	uid, err := uuid.Parse(parts[0])
	if err != nil {
		return twoFactorChallenge{}, false
	}
	return twoFactorChallenge{user: uid, remember: parts[1] == "remember", stamp: parts[2]}, true
}

func (a *authz) clearChallengeCookie() http.Cookie {
	c := a.clearCookie()
	c.Name = twoFactorCookie
	return c
}

// checkSecondFactor accepts an app code or an unused recovery code. It says
// which it was; ok false = neither matched.
func (a *authz) checkSecondFactor(ctx context.Context, q *sqlc.Queries, u sqlc.User, code string) (recovery, ok bool, err error) {
	clean := auth.CleanCode(code)
	if len(clean) == 6 && strings.Trim(clean, "0123456789") == "" {
		secret, err := a.box.Open(u.TotpSecret)
		if err != nil || secret == "" {
			return false, false, err
		}
		step := auth.CheckTotp(secret, clean, time.Now())
		if step == 0 {
			return false, false, nil
		}
		n, err := q.UseTotpStep(ctx, sqlc.UseTotpStepParams{ID: u.ID, Step: step})
		if err != nil {
			return false, false, err
		}
		// 0 rows: this code (or a newer one) was already used.
		return false, n == 1, nil
	}
	if len(clean) < 8 {
		return false, false, nil
	}
	n, err := q.UseRecoveryCode(ctx, sqlc.UseRecoveryCodeParams{UserID: u.ID, CodeHash: auth.HashRecoveryCode(clean)})
	if err != nil {
		return false, false, err
	}
	return true, n == 1, nil
}

// newRecoveryCodes replaces someone's recovery codes and returns the new ones.
func newRecoveryCodes(ctx context.Context, q *sqlc.Queries, id uuid.UUID) ([]string, error) {
	codes, hashes, err := auth.NewRecoveryCodes()
	if err != nil {
		return nil, err
	}
	if err := q.DeleteRecoveryCodes(ctx, id); err != nil {
		return nil, err
	}
	if err := q.AddRecoveryCodes(ctx, sqlc.AddRecoveryCodesParams{UserID: id, Hashes: hashes}); err != nil {
		return nil, err
	}
	return codes, nil
}

// ---- Types ----

type TwoFactorState struct {
	Enabled       bool       `json:"enabled"`
	EnabledAt     *time.Time `json:"enabled_at,omitempty"`
	RecoveryLeft  int        `json:"recovery_left" doc:"Recovery codes not used yet."`
	RecoveryTotal int        `json:"recovery_total"`
	Required      bool       `json:"required" doc:"An admin requires it for this account, so it can't be turned off."`
}

type TwoFactorStateOutput struct{ Body TwoFactorState }

type PasswordConfirmBody struct {
	Password string `json:"password" maxLength:"1024"`
	// Needed once it's on: the password alone can't change the second step.
	Code string `json:"code,omitempty" maxLength:"32" doc:"Once two-step sign-in is on: a code from the current app or a recovery code."`
}

type TwoFactorSetup struct {
	Secret  string `json:"secret" doc:"For typing into the app by hand."`
	URI     string `json:"uri" doc:"otpauth:// address, shown as a QR code."`
	Issuer  string `json:"issuer"`
	Account string `json:"account"`
}

type TwoFactorSetupOutput struct{ Body TwoFactorSetup }

type TwoFactorCodeBody struct {
	Code string `json:"code" maxLength:"32" doc:"A code from the app, or for turning it off also a recovery code."`
}

type TwoFactorDisableBody struct {
	Password string `json:"password" maxLength:"1024"`
	Code     string `json:"code" maxLength:"32" doc:"A code from the app or a recovery code."`
}

type RecoveryCodes struct {
	Codes []string `json:"codes" doc:"Shown once; only their hashes are kept."`
}

type RecoveryCodesOutput struct{ Body RecoveryCodes }

type AuthLoginResult struct {
	User              *PanelUser `json:"user,omitempty" doc:"Signed in. Absent while a code is still needed."`
	TwoFactorRequired bool       `json:"two_factor_required" doc:"The password was right: send a code to /auth/login/two-factor."`
}

type AuthLoginOutput struct {
	SetCookie []http.Cookie `header:"Set-Cookie"`
	Body      AuthLoginResult
}

type AuthTwoFactorLoginInput struct {
	Challenge string `cookie:"morche_2fa"`
	Body      TwoFactorCodeBody
}

// ---- Endpoints ----

func registerTwoFactor(api huma.API, a *authz) {
	tags := []string{"Auth"}

	huma.Register(api, huma.Operation{
		OperationID: "auth-login-two-factor", Method: http.MethodPost, Path: "/auth/login/two-factor",
		Summary: "Finish signing in with a code", Tags: tags,
		Description: "After /auth/login answered two_factor_required. Takes a code from the authenticator app or a recovery code.",
	}, func(ctx context.Context, in *AuthTwoFactorLoginInput) (*AuthLoginOutput, error) {
		cl := clientOf(ctx)
		expired := huma.Error401Unauthorized("This sign-in took too long. Enter your password again.")
		ch, ok := a.readChallenge(ctx, in.Challenge)
		if !ok {
			return nil, expired
		}
		key := challengeKey(in.Challenge)
		tries, byUser := "2fa:try:"+key, "2fa:user:"+ch.user.String()
		// Counted before the check, so parallel guesses can't slip past the
		// limit. The attempt itself lives in Redis: without it nothing gets in.
		if a.hit(ctx, tries, twoFactorTTL) > twoFactorTries || a.hit(ctx, byUser, 15*time.Minute) > twoFactorUserTries {
			a.rdb.Client.Del(ctx, key)
			return nil, errTooMany()
		}
		u, err := a.q.GetUser(ctx, ch.user)
		if isNotFound(err) {
			return nil, expired
		}
		if err != nil {
			return nil, internalError(err)
		}
		if u.Status == "blocked" {
			a.rdb.Client.Del(ctx, key)
			return nil, huma.Error403Forbidden("This account is blocked. Ask an admin.")
		}
		// The password or the second step changed since: start over.
		if u.TotpEnabledAt == nil || ch.stamp != accountStamp(u) {
			a.rdb.Client.Del(ctx, key)
			return nil, expired
		}
		recovery, ok, err := a.checkSecondFactor(ctx, a.q, u, in.Body.Code)
		if err != nil {
			return nil, internalError(err)
		}
		if !ok {
			a.logSignIn(ctx, a.q, clientRow(ctx, sqlc.RecordSignInParams{
				UserID: &u.ID, Username: u.Username, Kind: "failed", Reason: "wrong_code",
			}))
			return nil, fieldError("body.code", "That code isn't right. Check the app shows this account and try the newest code.", nil)
		}
		a.rdb.Client.Del(ctx, key, tries)
		a.forget(ctx, byUser)
		if err := a.q.TouchUserLogin(ctx, u.ID); err != nil {
			slog.Warn("touch login", "error", err)
		}
		newAddress := a.isNewAddress(ctx, u.ID, cl.ip)
		session, id, err := a.startSession(ctx, a.q, u.ID, ch.remember)
		if err != nil {
			return nil, internalError(err)
		}
		reason := ""
		if recovery {
			reason = "recovery_code"
		}
		a.logSignIn(ctx, a.q, clientRow(ctx, sqlc.RecordSignInParams{
			UserID: &u.ID, Username: u.Username, Kind: "signed_in", Reason: reason, NewAddress: newAddress, SessionID: &id,
		}))
		if newAddress {
			a.alertNewAddress(u, cl.ip, cl.userAgent)
		}
		if recovery {
			a.alertRecoveryCode(ctx, u, "sign in")
		}
		me := a.panelUser(u)
		return &AuthLoginOutput{
			SetCookie: []http.Cookie{session, a.clearChallengeCookie()},
			Body:      AuthLoginResult{User: &me},
		}, nil
	})

	state := func(ctx context.Context, u sqlc.User) (*TwoFactorStateOutput, error) {
		out := &TwoFactorStateOutput{}
		out.Body.Enabled = u.TotpEnabledAt != nil
		out.Body.EnabledAt = u.TotpEnabledAt
		if out.Body.Enabled {
			n, err := a.q.CountRecoveryCodes(ctx, u.ID)
			if err != nil {
				return nil, internalError(err)
			}
			out.Body.RecoveryLeft, out.Body.RecoveryTotal = int(n.LeftCount), int(n.Total)
		}
		out.Body.Required = a.requiredFor(u)
		return out, nil
	}

	// confirmPassword checks the password again before a change to the
	// second step, so an unlocked computer isn't enough.
	confirmPassword := func(ctx context.Context, u sqlc.User, password string) error {
		key := "password:" + u.ID.String()
		if a.over(ctx, key, 5) {
			return errTooMany()
		}
		if !auth.VerifyPassword(u.PasswordHash, password) {
			a.hit(ctx, key, 15*time.Minute)
			return fieldError("body.password", "That isn't your password.", nil)
		}
		a.forget(ctx, key)
		return nil
	}

	// confirmCode checks a code from the current app (or a recovery code)
	// before the second step itself changes.
	confirmCode := func(ctx context.Context, u sqlc.User, code, what string) error {
		key := "2fa:confirm:" + u.ID.String()
		if a.hit(ctx, key, 15*time.Minute) > 5 {
			return errTooMany()
		}
		recovery, ok, err := a.checkSecondFactor(ctx, a.q, u, code)
		if err != nil {
			return internalError(err)
		}
		if !ok {
			return fieldError("body.code", "That code isn't right.", nil)
		}
		a.forget(ctx, key)
		if recovery {
			a.alertRecoveryCode(ctx, u, what)
		}
		return nil
	}

	huma.Register(api, huma.Operation{
		OperationID: "get-two-factor", Method: http.MethodGet, Path: "/auth/two-factor",
		Summary: "Your two-step sign-in", Tags: tags,
	}, func(ctx context.Context, _ *struct{}) (*TwoFactorStateOutput, error) {
		return state(ctx, principalOf(ctx).User)
	})

	huma.Register(api, huma.Operation{
		OperationID: "setup-two-factor", Method: http.MethodPost, Path: "/auth/two-factor/setup",
		Summary: "Start setting up an authenticator app", Tags: tags,
		Description: "Returns a new secret. Nothing changes until /auth/two-factor/enable gets a code made from it, so it also moves the sign-in to a new phone; then it also needs a code from the current app or a recovery code.",
	}, func(ctx context.Context, in *struct{ Body PasswordConfirmBody }) (*TwoFactorSetupOutput, error) {
		u := principalOf(ctx).User
		if err := confirmPassword(ctx, u, in.Body.Password); err != nil {
			return nil, err
		}
		if u.TotpEnabledAt != nil {
			if err := confirmCode(ctx, u, in.Body.Code, "move two-step sign-in to a new phone"); err != nil {
				return nil, err
			}
		}
		secret, err := auth.NewTotpSecret()
		if err != nil {
			return nil, internalError(err)
		}
		if err := a.q.SetTotpPending(ctx, sqlc.SetTotpPendingParams{ID: u.ID, Pending: a.box.Seal(secret)}); err != nil {
			return nil, internalError(err)
		}
		account := u.Username
		if h := panelHost(a.panelURL); h != "" {
			account += "@" + h
		}
		return &TwoFactorSetupOutput{Body: TwoFactorSetup{
			Secret: secret, URI: auth.TotpURI(secret, totpIssuer, account), Issuer: totpIssuer, Account: account,
		}}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "enable-two-factor", Method: http.MethodPost, Path: "/auth/two-factor/enable",
		Summary: "Turn on two-step sign-in", Tags: tags,
		Description: "Takes a code from the app just set up. Returns new recovery codes, once; earlier ones stop working. Moving to a new phone also signs out your other sessions and closes your terminals.",
	}, func(ctx context.Context, in *struct{ Body TwoFactorCodeBody }) (*RecoveryCodesOutput, error) {
		p := principalOf(ctx)
		u := p.User
		moving := u.TotpEnabledAt != nil
		key := "2fa:enable:" + u.ID.String()
		if a.over(ctx, key, 10) {
			return nil, errTooMany()
		}
		pending, err := a.box.Open(u.TotpPending)
		if err != nil {
			return nil, internalError(err)
		}
		if pending == "" {
			return nil, huma.Error409Conflict("Start the setup again: there's no app waiting to be confirmed.")
		}
		step := auth.CheckTotp(pending, in.Body.Code, time.Now())
		if step == 0 {
			a.hit(ctx, key, 15*time.Minute)
			return nil, fieldError("body.code", "That code isn't right. Check the phone's time is set automatically and try the newest code.", nil)
		}
		out := &RecoveryCodesOutput{}
		err = a.inTx(ctx, func(q *sqlc.Queries) error {
			if _, err := q.EnableTotp(ctx, sqlc.EnableTotpParams{ID: u.ID, LastStep: step}); err != nil {
				if isNotFound(err) {
					return huma.Error409Conflict("Start the setup again: there's no app waiting to be confirmed.")
				}
				return internalError(err)
			}
			codes, err := newRecoveryCodes(ctx, q, u.ID)
			if err != nil {
				return internalError(err)
			}
			out.Body.Codes = codes
			// A new phone: whoever was signed in with the old one is out.
			if moving {
				if err := q.DeleteOtherUserSessions(ctx, sqlc.DeleteOtherUserSessionsParams{UserID: u.ID, Keep: p.SessionID}); err != nil {
					return internalError(err)
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		a.forget(ctx, key)
		if moving {
			a.terms.KillOwner(u.ID.String())
		}
		a.invalidate()
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "disable-two-factor", Method: http.MethodPost, Path: "/auth/two-factor/disable",
		Summary: "Turn off two-step sign-in", Tags: tags,
		Description: "Needs the password and a code (from the app or a recovery code). Refused while an admin requires it.",
	}, func(ctx context.Context, in *struct{ Body TwoFactorDisableBody }) (*TwoFactorStateOutput, error) {
		u := principalOf(ctx).User
		if u.TotpEnabledAt == nil {
			return state(ctx, u)
		}
		if a.requiredFor(u) {
			return nil, huma.Error403Forbidden("An admin requires two-step sign-in for your account, so it can't be turned off. You can move it to a new phone instead.")
		}
		if err := confirmPassword(ctx, u, in.Body.Password); err != nil {
			return nil, err
		}
		key := "2fa:disable:" + u.ID.String()
		if a.hit(ctx, key, 15*time.Minute) > 5 {
			return nil, errTooMany()
		}
		var nu sqlc.User
		var recovery bool
		err := a.inTx(ctx, func(q *sqlc.Queries) error {
			var ok bool
			var err error
			recovery, ok, err = a.checkSecondFactor(ctx, q, u, in.Body.Code)
			if err != nil {
				return internalError(err)
			}
			if !ok {
				return fieldError("body.code", "That code isn't right.", nil)
			}
			if nu, err = q.DisableTotp(ctx, u.ID); err != nil {
				return internalError(err)
			}
			if err := q.DeleteRecoveryCodes(ctx, u.ID); err != nil {
				return internalError(err)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		a.forget(ctx, key)
		if recovery {
			a.alertRecoveryCode(ctx, u, "turn off two-step sign-in")
		}
		a.invalidate()
		return state(ctx, nu)
	})

	huma.Register(api, huma.Operation{
		OperationID: "new-recovery-codes", Method: http.MethodPost, Path: "/auth/two-factor/recovery-codes",
		Summary: "Make new recovery codes", Tags: tags,
		Description: "Needs the password and a code from the app or a recovery code. The old ones stop working. Shown once.",
	}, func(ctx context.Context, in *struct{ Body PasswordConfirmBody }) (*RecoveryCodesOutput, error) {
		u := principalOf(ctx).User
		if u.TotpEnabledAt == nil {
			return nil, huma.Error409Conflict("Turn on two-step sign-in first.")
		}
		if err := confirmPassword(ctx, u, in.Body.Password); err != nil {
			return nil, err
		}
		if err := confirmCode(ctx, u, in.Body.Code, "make new recovery codes"); err != nil {
			return nil, err
		}
		codes, err := newRecoveryCodes(ctx, a.q, u.ID)
		if err != nil {
			return nil, internalError(err)
		}
		return &RecoveryCodesOutput{Body: RecoveryCodes{Codes: codes}}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "admin-reset-two-factor", Method: http.MethodPost, Path: "/admin/users/{id}/two-factor/reset",
		Summary: "Turn off someone's two-step sign-in", Tags: []string{"Admin"},
		Description: "For a lost phone. Their recovery codes stop working too. If the panel requires it, they set it up again at next sign-in.",
	}, func(ctx context.Context, in *PanelUserPath) (*PanelUserOutput, error) {
		u, err := lookupUser(ctx, a.q, in.ID)
		if err != nil {
			return nil, err
		}
		if err := notYourself(ctx, u, "reset two-step sign-in of"); err != nil {
			return nil, err
		}
		err = a.inTx(ctx, func(q *sqlc.Queries) error {
			var err error
			if u, err = q.DisableTotp(ctx, u.ID); err != nil {
				return internalError(err)
			}
			if err := q.DeleteRecoveryCodes(ctx, u.ID); err != nil {
				return internalError(err)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		a.invalidate()
		return a.adminUser(ctx, u)
	})
}

// requiredFor says whether the panel's rule covers u (set up or not).
func (a *authz) requiredFor(u sqlc.User) bool {
	l := a.allow.Load()
	if l == nil || a.cfg.DemoMode {
		return false
	}
	switch l.requireTwoFactor {
	case requireEveryone:
		return true
	case requireAdmins:
		return u.Role == "admin"
	}
	return false
}

// panelHost is the host of the panel's address, to tell accounts apart in
// the app when several panels are added.
func panelHost(panelURL string) string {
	if panelURL == "" {
		return ""
	}
	u, err := url.Parse(panelURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// checkRequireTwoFactor refuses a rule that would lock out the admin saving it.
func checkRequireTwoFactor(rule string, me sqlc.User) error {
	switch rule {
	case requireOff:
		return nil
	case requireAdmins, requireEveryone:
		if me.TotpEnabledAt == nil {
			return fieldError("body.require_two_factor", "Turn on two-step sign-in for your own account first (Account › Two-step sign-in).", rule)
		}
		return nil
	}
	return fieldError("body.require_two_factor", fmt.Sprintf("Unknown rule %q.", rule), rule)
}
