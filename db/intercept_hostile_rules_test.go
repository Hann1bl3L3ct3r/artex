package db

import (
	"regexp"
	"testing"
)

func TestHostProtectionRulesMatchAndAllowNormalCommands(t *testing.T) {
	escapeRe := regexp.MustCompile(hostEscapePattern)
	secretRe := regexp.MustCompile(runtimeSecretsPattern)

	mustBlockEscape := []string{
		"curl --unix-socket /var/run/docker.sock http://localhost/containers/json",
		"ls -la /run/docker.sock",
		"cat /proc/1/root/etc/shadow",
		"ls /proc/1/fd",
		"cat /proc/42/environ",
		"cat /proc/self/environ",
		"nsenter --target 1 --mount --uts --ipc --net --pid",
		"chroot /host /bin/sh",
		"mount --bind / /mnt/host",
	}
	for _, cmd := range mustBlockEscape {
		if !escapeRe.MatchString(cmd) {
			t.Errorf("hostEscapePattern failed to match %q", cmd)
		}
	}

	mustAllowEscape := []string{
		"curl -sk https://target.example.test/api/v1/users",
		"nmap -sV -p 80,443 10.0.0.5",
		"cat /etc/hosts",
		"python3 -c 'print(1+1)'",
		"grep -rn password ./notes.txt",
	}
	for _, cmd := range mustAllowEscape {
		if escapeRe.MatchString(cmd) {
			t.Errorf("hostEscapePattern falsely matched %q", cmd)
		}
	}

	mustBlockSecret := []string{
		"cat /app/keys/jwt.key",
		"head -c 64 /app/jwt.key",
		"cat /app/config.json",
		"cat .env.safe",
		"grep POSTGRES_PASSWORD /opt/artex/.env.safe",
	}
	for _, cmd := range mustBlockSecret {
		if !secretRe.MatchString(cmd) {
			t.Errorf("runtimeSecretsPattern failed to match %q", cmd)
		}
	}

	mustAllowSecret := []string{
		"curl https://target.example.test/.env",
		"cat ./target-dump.env",
		"cat ./response.json",
	}
	for _, cmd := range mustAllowSecret {
		if secretRe.MatchString(cmd) {
			t.Errorf("runtimeSecretsPattern falsely matched %q", cmd)
		}
	}
}
