package main

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Client is a Bank Frick Web API client. Authorize() populates JWT.
type Client struct {
	BaseURL   string
	APIKey    string
	Key       *rsa.PrivateKey
	JWT       string
	HTTP      *http.Client
	AuthTTL   time.Duration // requested JWT lifetime, default 1h
	CachePath string        // if non-empty, EnsureAuthorized reads/writes here
}

func loadRSAKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := ssh.ParseRawPrivateKey(data)
	if err != nil {
		return nil, err
	}
	key, ok := raw.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key is %T, not *rsa.PrivateKey", raw)
	}
	return key, nil
}

func signRSASHA512(key *rsa.PrivateKey, body []byte) (string, error) {
	h := sha512.New()
	h.Write(body)
	sig, err := rsa.SignPKCS1v15(nil, key, crypto.SHA512, h.Sum(nil))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

type authorizeReq struct {
	Key        string `json:"key"`
	ValidUntil string `json:"validUntil,omitempty"`
}
type authorizeResp struct {
	Token string `json:"token"`
}

// Authorize performs POST /v2/authorize and stores the JWT on the client.
// validUntil defaults to one hour from now; override via --auth-ttl.
func (c *Client) Authorize() error {
	ttl := c.AuthTTL
	if ttl == 0 {
		ttl = time.Hour
	}
	body, err := json.Marshal(authorizeReq{
		Key:        c.APIKey,
		ValidUntil: time.Now().Add(ttl).Format("2006-01-02T15:04"),
	})
	if err != nil {
		return err
	}
	sig, err := signRSASHA512(c.Key, body)
	if err != nil {
		return err
	}
	req, _ := http.NewRequest("POST", c.BaseURL+"/v2/authorize", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("algorithm", "rsa-sha512")
	req.Header.Set("Signature", sig)

	resp, err := c.client().Do(req)
	if err != nil {
		return err
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("authorize: %s: %s", resp.Status, string(raw))
	}
	var r authorizeResp
	if err := json.Unmarshal(raw, &r); err != nil {
		return fmt.Errorf("parse: %w; body=%s", err, string(raw))
	}
	c.JWT = r.Token
	return nil
}

func (c *Client) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

// Get performs an authenticated GET and decodes the JSON response into out.
// path can include query string; it's joined onto BaseURL as-is.
func (c *Client) Get(path string, out any) error {
	req, _ := http.NewRequest("GET", c.BaseURL+path, nil)
	if c.JWT != "" {
		req.Header.Set("Authorization", "Bearer "+c.JWT)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.client().Do(req)
	if err != nil {
		return err
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s %s: %s: %s", "GET", path, resp.Status, strings.TrimSpace(string(raw)))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// ---------- response types (partial – only what we use) ----------

type Account struct {
	Account            string  `json:"account"`
	Available          float64 `json:"available"`
	Balance            float64 `json:"balance"`
	BalanceRefCurrency float64 `json:"balanceRefCurrency"`
	CashAccountType    string  `json:"cashAccountType"`
	Category           string  `json:"category"`
	Currency           string  `json:"currency"`
	Customer           string  `json:"customer"`
	IBAN               string  `json:"iban"`
	RefCurrency        string  `json:"refCurrency"`
	Type               string  `json:"type"`
}

// CustomerID returns the leading digits of the Customer field ("0104183 Karl
// Brockman" → "0104183").
func (a Account) CustomerID() string {
	f := strings.Fields(a.Customer)
	if len(f) > 0 {
		return f[0]
	}
	return a.Customer
}

// AccountPath returns the part after the slash ("0104183/001.000.752" →
// "001.000.752"), suitable for the {account} URL param.
func (a Account) AccountPath() string {
	if i := strings.Index(a.Account, "/"); i >= 0 {
		return a.Account[i+1:]
	}
	return a.Account
}

type AccountsResp struct {
	Accounts    []Account `json:"accounts"`
	MoreResults bool      `json:"moreResults"`
	ResultSet   int       `json:"resultSetSize"`
}

type TxParty struct {
	Name             string `json:"name,omitempty"`
	Address          string `json:"address,omitempty"`
	Postalcode       string `json:"postalcode,omitempty"`
	City             string `json:"city,omitempty"`
	Country          string `json:"country,omitempty"`
	IBAN             string `json:"iban,omitempty"`
	VBAN             string `json:"vban,omitempty"`
	BIC              string `json:"bic,omitempty"`
	CreditInstitute  string `json:"creditInstitution,omitempty"`
	AccountNumber    string `json:"accountNumber,omitempty"`
}

type Transaction struct {
	OrderID         int64   `json:"orderId"`
	CustomID        string  `json:"customId"`
	TransactionNr   string  `json:"transactionNr"`
	ServiceType     string  `json:"serviceType"`
	TransactionCode string  `json:"transactionCode"`
	Type            string  `json:"type"`
	State           string  `json:"state"`
	Direction       string  `json:"direction"`
	Amount          float64 `json:"amount"`
	TotalAmount     float64 `json:"totalAmount"`
	Currency        string  `json:"currency"`
	Valuta          string  `json:"valuta"`
	BookingDate     string  `json:"bookingDate"`
	Reference       string  `json:"reference"`
	Debitor         TxParty `json:"debitor"`
	Creditor        TxParty `json:"creditor"`
}

type TransactionsResp struct {
	Transactions []Transaction `json:"transactions"`
	MoreResults  bool          `json:"moreResults"`
	ResultSet    int           `json:"resultSetSize"`
}

// Transactions fetches /v2/accounts/{customer}/{account}/transactions with
// filters passed as query params (e.g. "status": "BOOKED").
func (c *Client) Transactions(customer, account string, filters map[string]string) (*TransactionsResp, error) {
	q := url.Values{}
	for k, v := range filters {
		q.Set(k, v)
	}
	path := fmt.Sprintf("/v2/accounts/%s/%s/transactions", customer, account)
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var r TransactionsResp
	if err := c.Get(path, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Accounts fetches /v2/accounts.
func (c *Client) Accounts() (*AccountsResp, error) {
	var r AccountsResp
	if err := c.Get("/v2/accounts", &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// ---------- signed write requests ----------

// signedRequest marshals body as JSON, signs it with RSA-SHA512, sends as
// method to path, and decodes the response JSON into out (out may be nil).
// path may be a relative path (joined onto BaseURL) or an absolute URL.
// body may be nil, in which case no body is sent and the signature is over
// empty bytes (needed for signed GETs like the notification list).
func (c *Client) signedRequest(method, path string, body any, out any) error {
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	sig, err := signRSASHA512(c.Key, raw)
	if err != nil {
		return err
	}
	url := path
	if !strings.HasPrefix(path, "http") {
		url = c.BaseURL + path
	}
	req, _ := http.NewRequest(method, url, nil)
	if len(raw) > 0 {
		req.Body = io.NopCloser(bytes.NewReader(raw))
		req.ContentLength = int64(len(raw))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.JWT)
	req.Header.Set("algorithm", "rsa-sha512")
	req.Header.Set("Signature", sig)
	resp, err := c.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		if out == nil || len(respBody) == 0 {
			return nil
		}
		return json.Unmarshal(respBody, out)
	default:
		return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(respBody)))
	}
}

// ---------- create / delete / sign ----------

// CreateTx is the shape we send in PUT /v2/transactions. Pointers on optional
// scalars so we can omit rather than send the zero value.
type CreateTx struct {
	CustomID              string            `json:"customId"`
	Type                  string            `json:"type"`
	Amount                float64           `json:"amount"`
	Currency              string            `json:"currency"`
	Express               *bool             `json:"express,omitempty"`
	Valuta                string            `json:"valuta,omitempty"`
	ValutaIsExecutionDate *bool             `json:"valutaIsExecutionDate,omitempty"`
	Reference             string            `json:"reference,omitempty"`
	PurposeOfPayment      string            `json:"purposeOfPayment,omitempty"`
	Charge                string            `json:"charge,omitempty"`
	Correspondence        *bool             `json:"correspondence,omitempty"`
	OrderingCustomer      *OrderingCustomer `json:"orderingCustomer,omitempty"`
	Debitor               TxParty           `json:"debitor"`
	Creditor              TxParty           `json:"creditor"`
}

// OrderingCustomer is the full address block of the person who initiated the
// payment. Required when correspondence=true, and typically required for
// international and SEPA_INSTANT transfers.
type OrderingCustomer struct {
	Name       string `json:"name,omitempty"`
	Address    string `json:"address,omitempty"`
	Postalcode string `json:"postalcode,omitempty"`
	City       string `json:"city,omitempty"`
	Country    string `json:"country,omitempty"`
}

func BoolPtr(b bool) *bool { return &b }

// CreateTransactions issues PUT /v2/transactions. When test=true, the server
// only validates without persisting (and skips customId uniqueness check).
func (c *Client) CreateTransactions(txs []CreateTx, test bool) (*TransactionsResp, error) {
	path := "/v2/transactions"
	if test {
		path += "?test=true"
	}
	var out TransactionsResp
	err := c.signedRequest("PUT", path, map[string]any{"transactions": txs}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteTransactions issues DELETE /v2/transactions.
func (c *Client) DeleteTransactions(orderIDs []int64) (*TransactionsResp, error) {
	var out TransactionsResp
	err := c.signedRequest("DELETE", "/v2/transactions",
		map[string]any{"orderIds": orderIDs}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// SignWithoutTan issues POST /v2/signTransactionWithoutTan. Requires the API
// key to have the `signTransactionWithoutTan` scope.
func (c *Client) SignWithoutTan(orderIDs []int64) (*TransactionsResp, error) {
	var out TransactionsResp
	err := c.signedRequest("POST", "/v2/signTransactionWithoutTan",
		map[string]any{"orderIds": orderIDs}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// RequestTanResp mirrors /v2/requestTan's response.
type RequestTanResp struct {
	ChallengeID string `json:"challengeId"`
	Expires     string `json:"expires"`
}

// RequestTan issues POST /v2/requestTan. method: SMS_TAN, PUSH_TAN, SECURITY_TOKEN.
func (c *Client) RequestTan(orderIDs []int64, method string) (*RequestTanResp, error) {
	var out RequestTanResp
	err := c.signedRequest("POST", "/v2/requestTan",
		map[string]any{"orderIds": orderIDs, "method": method}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// SignWithTan issues POST /v2/signTransactionWithTan.
func (c *Client) SignWithTan(challengeID, tan string) (*TransactionsResp, error) {
	var out TransactionsResp
	err := c.signedRequest("POST", "/v2/signTransactionWithTan",
		map[string]any{"challengeId": challengeID, "tan": tan}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// CancelTan issues DELETE /v2/requestTan.
func (c *Client) CancelTan(challengeID string) error {
	return c.signedRequest("DELETE", "/v2/requestTan",
		map[string]any{"challengeId": challengeID}, nil)
}

// ---------- Instant transaction notification rules ----------
//
// The notification API lives at a different host (api.bankfrick.li) but uses
// the same JWT + RSA-SHA512 signing scheme.

// notifBase returns the notification API root that matches c.BaseURL.
func (c *Client) notifBase() string {
	if strings.Contains(c.BaseURL, "olbtest") || strings.Contains(c.BaseURL, "olbsandbox") {
		return "https://api-test.bankfrick.li/onlinebanking/notifications"
	}
	return "https://api.bankfrick.li/onlinebanking/notifications"
}

const (
	EventReceived = "INSTANT_TRANSACTION_RECEIVED"
	EventExecuted = "INSTANT_TRANSACTION_EXECUTED"
	EventRejected = "INSTANT_TRANSACTION_REJECTED"
)

type NotifTargets struct {
	WebhookURL string `json:"webhookUrl"`
}

type NotifEvent struct {
	Type string `json:"type"`
}

type NotifCreateRulesReq struct {
	Name           string       `json:"name"`
	AccountNumbers []string     `json:"accountNumbers"`
	Targets        NotifTargets `json:"targets"`
	Events         []NotifEvent `json:"events"`
}

type NotifRule struct {
	ID             string       `json:"id"`
	Status         string       `json:"status"` // ACTIVE / INACTIVE
	Name           string       `json:"name"`
	AccountNumber  string       `json:"accountNumber"`
	Targets        NotifTargets `json:"targets"`
	Events         []NotifEvent `json:"events"`
	CreatedBy      string       `json:"createdBy,omitempty"`
	CreatedAt      string       `json:"createdAt,omitempty"`
	LastModifiedBy string       `json:"lastModifiedBy,omitempty"`
	LastModifiedAt string       `json:"lastModifiedAt,omitempty"`
}

type NotifRulesList struct {
	Rules      []NotifRule `json:"rules"`
	Pagination struct {
		TotalCount int  `json:"totalCount"`
		PageIndex  int  `json:"pageIndex"`
		PageSize   int  `json:"pageSize"`
		HasMore    bool `json:"hasMore"`
	} `json:"pagination"`
}

type NotifCreatedRules struct {
	Rules []NotifRule `json:"rules"`
}

// NotifListRules fetches one page of notification rules.
func (c *Client) NotifListRules(pageIndex, pageSize int) (*NotifRulesList, error) {
	if pageSize == 0 {
		pageSize = 100
	}
	u := fmt.Sprintf("%s/topics/instant-transactions/rules?pageIndex=%d&pageSize=%d",
		c.notifBase(), pageIndex, pageSize)
	var out NotifRulesList
	if err := c.signedRequest("GET", u, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// NotifCreateRules creates one rule per account.
func (c *Client) NotifCreateRules(req NotifCreateRulesReq) (*NotifCreatedRules, error) {
	u := c.notifBase() + "/topics/instant-transactions/rules"
	var out NotifCreatedRules
	if err := c.signedRequest("POST", u, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// NotifActivateRule / NotifDeactivateRule toggle a rule by UUID.
func (c *Client) NotifActivateRule(id string) error {
	u := c.notifBase() + "/topics/instant-transactions/rules/activation"
	return c.signedRequest("POST", u, map[string]string{"id": id}, nil)
}

func (c *Client) NotifDeactivateRule(id string) error {
	u := c.notifBase() + "/topics/instant-transactions/rules/deactivation"
	return c.signedRequest("POST", u, map[string]string{"id": id}, nil)
}

// ---------- JWT cache ----------

type jwtCache struct {
	JWT     string    `json:"jwt"`
	Exp     time.Time `json:"exp"`
	KeyHash string    `json:"keyHash"` // sha256 prefix of API key
	Base    string    `json:"baseURL"` // guard against swapping prod/sandbox
}

// DefaultJWTCachePath returns $XDG_CACHE_HOME/frickgo/jwt.json
// (or ~/.cache/frickgo/jwt.json).
func DefaultJWTCachePath() string {
	if xdg := os.Getenv("XDG_CACHE_HOME"); xdg != "" {
		return filepath.Join(xdg, "frickgo", "jwt.json")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".cache", "frickgo", "jwt.json")
}

func keyFingerprint(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:8])
}

// decodeJWTExp reads the `exp` claim from a JWT's payload.
func decodeJWTExp(jwt string) (time.Time, error) {
	parts := strings.Split(jwt, ".")
	if len(parts) < 2 {
		return time.Time{}, fmt.Errorf("malformed JWT")
	}
	// Try both raw and padded URL-safe base64.
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		payload, err = base64.URLEncoding.DecodeString(parts[1])
		if err != nil {
			return time.Time{}, fmt.Errorf("decode payload: %w", err)
		}
	}
	var p struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return time.Time{}, fmt.Errorf("parse payload: %w", err)
	}
	if p.Exp == 0 {
		return time.Time{}, fmt.Errorf("no exp claim in JWT")
	}
	return time.Unix(p.Exp, 0), nil
}

// tryLoadCache reads c.CachePath and, if valid for this key+base and not near
// expiry, populates c.JWT. Returns (true, exp) on hit.
func (c *Client) tryLoadCache() (bool, time.Time) {
	if c.CachePath == "" {
		return false, time.Time{}
	}
	data, err := os.ReadFile(c.CachePath)
	if err != nil {
		return false, time.Time{}
	}
	var cache jwtCache
	if err := json.Unmarshal(data, &cache); err != nil {
		return false, time.Time{}
	}
	if cache.KeyHash != keyFingerprint(c.APIKey) || cache.Base != c.BaseURL {
		return false, time.Time{}
	}
	// Require at least 30s of remaining life.
	if time.Now().After(cache.Exp.Add(-30 * time.Second)) {
		return false, time.Time{}
	}
	c.JWT = cache.JWT
	return true, cache.Exp
}

// saveCache writes the current JWT to c.CachePath with 0600 perms.
func (c *Client) saveCache() error {
	if c.CachePath == "" || c.JWT == "" {
		return nil
	}
	exp, err := decodeJWTExp(c.JWT)
	if err != nil {
		return fmt.Errorf("decode exp: %w", err)
	}
	cache := jwtCache{
		JWT:     c.JWT,
		Exp:     exp,
		KeyHash: keyFingerprint(c.APIKey),
		Base:    c.BaseURL,
	}
	b, _ := json.MarshalIndent(cache, "", "  ")
	if err := os.MkdirAll(filepath.Dir(c.CachePath), 0o700); err != nil {
		return err
	}
	return os.WriteFile(c.CachePath, b, 0o600)
}

// EnsureAuthorized uses a cached JWT if available and fresh, otherwise
// performs a new Authorize() and saves to cache. Returns the JWT expiry.
func (c *Client) EnsureAuthorized() (time.Time, bool, error) {
	if ok, exp := c.tryLoadCache(); ok {
		return exp, true, nil
	}
	if err := c.Authorize(); err != nil {
		return time.Time{}, false, err
	}
	if err := c.saveCache(); err != nil {
		// Not fatal; log via stderr.
		fmt.Fprintf(os.Stderr, "cache write failed: %v\n", err)
	}
	exp, _ := decodeJWTExp(c.JWT)
	return exp, false, nil
}

// ClearCache removes the cached JWT.
func (c *Client) ClearCache() error {
	if c.CachePath == "" {
		return nil
	}
	err := os.Remove(c.CachePath)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
