// Package flagenv loads command flags from environment variables.
package flagenv

import (
	"fmt"
	"os"
	"strings"

	"github.com/anmitsu/go-shlex"
	"github.com/spf13/pflag"
)

// Load sets each unchanged flag from an environment variable named after it.
// Flag names are uppercased with '-' replaced by '_'. Repeatable flags use
// shell-like splitting so one variable can carry multiple values.
func Load(flags *pflag.FlagSet) error {
	var loadErr error
	flags.VisitAll(func(flag *pflag.Flag) {
		if loadErr != nil || flag.Changed {
			return
		}
		name := strings.ToUpper(strings.ReplaceAll(flag.Name, "-", "_"))
		value, ok := os.LookupEnv(name)
		if !ok {
			return
		}
		if err := setFlagValue(flag, value); err != nil {
			loadErr = fmt.Errorf("parse environment variable %s: %w", name, err)
		}
	})
	return loadErr
}

func setFlagValue(flag *pflag.Flag, value string) error {
	slice, ok := flag.Value.(pflag.SliceValue)
	if !ok {
		return flag.Value.Set(value)
	}
	values, err := shlex.Split(value, true)
	if err != nil {
		return err
	}
	return slice.Replace(values)
}
