package broker

import (
	"fmt"
	"os"
	"regexp"

	"sigs.k8s.io/yaml"
)

// Account is one AWS role the broker can hand out credentials for.
type Account struct {
	// RoleARN is the role assumed with the actor's JWT. Its trust policy, not
	// the broker, decides which actors may have it.
	RoleARN string `json:"roleArn"`
	// DurationSeconds of the credentials: 900 to the role's maximum session
	// duration. Default 900.
	DurationSeconds int32 `json:"durationSeconds,omitempty"`
}

// Config maps the account names actors ask for to roles.
type Config struct {
	Accounts map[string]Account `json:"accounts"`
}

var (
	accountName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	roleARN     = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[\w+=,.@/-]{1,512}$`)
)

// DefaultDuration is the credentials' lifetime when an account sets none.
const DefaultDuration = 900

// LoadConfig reads and validates the broker's YAML configuration.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseConfig(b)
}

// ParseConfig validates a configuration; unknown fields are errors.
func ParseConfig(b []byte) (*Config, error) {
	var c Config
	if err := yaml.UnmarshalStrict(b, &c); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	if len(c.Accounts) == 0 {
		return nil, fmt.Errorf("no accounts")
	}
	for name, a := range c.Accounts {
		if !accountName.MatchString(name) {
			return nil, fmt.Errorf("account %q: name must match %s", name, accountName)
		}
		if !roleARN.MatchString(a.RoleARN) {
			return nil, fmt.Errorf("account %q: roleArn %q is not an IAM role ARN", name, a.RoleARN)
		}
		switch {
		case a.DurationSeconds == 0:
			a.DurationSeconds = DefaultDuration
		case a.DurationSeconds < 900 || a.DurationSeconds > 43200:
			return nil, fmt.Errorf("account %q: durationSeconds must be 900 to 43200, got %d", name, a.DurationSeconds)
		}
		c.Accounts[name] = a
	}
	return &c, nil
}
