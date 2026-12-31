package vulnintel

import (
	"regexp"
	"strings"
)

// Product is a product as the CPE dictionary names it.
type Product struct {
	Part    string // "a" application, "o" operating system, "h" hardware
	Vendor  string
	Product string
}

// CPE returns the product as the start of a CPE 2.3 name.
func (p Product) CPE() string { return "cpe:2.3:" + p.Part + ":" + p.Vendor + ":" + p.Product }

// known maps the names a product goes by in banners, headers and reports to
// its name in the CPE dictionary. A product that NVD files under more than
// one name is listed under the one its current records use. The names on the
// left are lower case with single spaces; see productKey.
var known = map[string]Product{
	// Web servers, proxies and application servers.
	"apache":                        {"a", "apache", "http_server"},
	"apache httpd":                  {"a", "apache", "http_server"},
	"apache http server":            {"a", "apache", "http_server"},
	"httpd":                         {"a", "apache", "http_server"},
	"nginx":                         {"a", "f5", "nginx"},
	"openresty":                     {"a", "openresty", "openresty"},
	"iis":                           {"a", "microsoft", "internet_information_services"},
	"microsoft iis":                 {"a", "microsoft", "internet_information_services"},
	"internet information services": {"a", "microsoft", "internet_information_services"},
	"tomcat":                        {"a", "apache", "tomcat"},
	"apache tomcat":                 {"a", "apache", "tomcat"},
	"jetty":                         {"a", "eclipse", "jetty"},
	"lighttpd":                      {"a", "lighttpd", "lighttpd"},
	"caddy":                         {"a", "caddyserver", "caddy"},
	"haproxy":                       {"a", "haproxy", "haproxy"},
	"squid":                         {"a", "squid-cache", "squid"},
	"traefik":                       {"a", "traefik", "traefik"},
	"envoy":                         {"a", "envoyproxy", "envoy"},
	"weblogic":                      {"a", "oracle", "weblogic_server"},
	"oracle weblogic":               {"a", "oracle", "weblogic_server"},
	"websphere":                     {"a", "ibm", "websphere_application_server"},
	"wildfly":                       {"a", "redhat", "wildfly"},
	"glassfish":                     {"a", "oracle", "glassfish_server"},
	"coldfusion":                    {"a", "adobe", "coldfusion"},

	// Languages, runtimes and libraries.
	"php":              {"a", "php", "php"},
	"openssl":          {"a", "openssl", "openssl"},
	"python":           {"a", "python", "python"},
	"node.js":          {"a", "nodejs", "node.js"},
	"nodejs":           {"a", "nodejs", "node.js"},
	"django":           {"a", "djangoproject", "django"},
	"flask":            {"a", "palletsprojects", "flask"},
	"werkzeug":         {"a", "palletsprojects", "werkzeug"},
	"rails":            {"a", "rubyonrails", "rails"},
	"ruby on rails":    {"a", "rubyonrails", "rails"},
	"laravel":          {"a", "laravel", "laravel"},
	"spring framework": {"a", "vmware", "spring_framework"},
	"spring boot":      {"a", "vmware", "spring_boot"},
	"struts":           {"a", "apache", "struts"},
	"apache struts":    {"a", "apache", "struts"},
	"log4j":            {"a", "apache", "log4j"},
	"shiro":            {"a", "apache", "shiro"},
	"apache shiro":     {"a", "apache", "shiro"},
	"next.js":          {"a", "vercel", "next.js"},
	"express":          {"a", "expressjs", "express"},
	"jquery":           {"a", "jquery", "jquery"},
	"bootstrap":        {"a", "getbootstrap", "bootstrap"},
	"angularjs":        {"a", "angularjs", "angular.js"},
	"fastjson":         {"a", "alibaba", "fastjson"},
	"jackson-databind": {"a", "fasterxml", "jackson-databind"},
	"thinkphp":         {"a", "thinkphp", "thinkphp"},

	// Content management, collaboration and developer platforms.
	"wordpress":       {"a", "wordpress", "wordpress"},
	"drupal":          {"a", "drupal", "drupal"},
	"joomla":          {"a", "joomla", `joomla\!`},
	"joomla!":         {"a", "joomla", `joomla\!`},
	"magento":         {"a", "magento", "magento"},
	"typo3":           {"a", "typo3", "typo3"},
	"moodle":          {"a", "moodle", "moodle"},
	"mediawiki":       {"a", "mediawiki", "mediawiki"},
	"confluence":      {"a", "atlassian", "confluence_server"},
	"jira":            {"a", "atlassian", "jira"},
	"bitbucket":       {"a", "atlassian", "bitbucket"},
	"gitlab":          {"a", "gitlab", "gitlab"},
	"gitea":           {"a", "gitea", "gitea"},
	"gogs":            {"a", "gogs", "gogs"},
	"jenkins":         {"a", "jenkins", "jenkins"},
	"teamcity":        {"a", "jetbrains", "teamcity"},
	"sonarqube":       {"a", "sonarsource", "sonarqube"},
	"nexus":           {"a", "sonatype", "nexus_repository_manager"},
	"grafana":         {"a", "grafana", "grafana"},
	"kibana":          {"a", "elastic", "kibana"},
	"elasticsearch":   {"a", "elastic", "elasticsearch"},
	"phpmyadmin":      {"a", "phpmyadmin", "phpmyadmin"},
	"roundcube":       {"a", "roundcube", "webmail"},
	"zimbra":          {"a", "synacor", "zimbra_collaboration_suite"},
	"exchange":        {"a", "microsoft", "exchange_server"},
	"exchange server": {"a", "microsoft", "exchange_server"},
	"sharepoint":      {"a", "microsoft", "sharepoint_server"},
	"owncloud":        {"a", "owncloud", "owncloud"},
	"nextcloud":       {"a", "nextcloud", "nextcloud_server"},
	"keycloak":        {"a", "redhat", "keycloak"},
	"liferay":         {"a", "liferay", "liferay_portal"},
	"openfire":        {"a", "igniterealtime", "openfire"},
	"zabbix":          {"a", "zabbix", "zabbix"},
	"nagios":          {"a", "nagios", "nagios"},
	"cacti":           {"a", "cacti", "cacti"},
	"webmin":          {"a", "webmin", "webmin"},
	"superset":        {"a", "apache", "superset"},
	"airflow":         {"a", "apache", "airflow"},
	"ofbiz":           {"a", "apache", "ofbiz"},
	"druid":           {"a", "apache", "druid"},
	"nacos":           {"a", "alibaba", "nacos"},
	"harbor":          {"a", "linuxfoundation", "harbor"},
	"portainer":       {"a", "portainer", "portainer"},
	"minio":           {"a", "minio", "minio"},
	"consul":          {"a", "hashicorp", "consul"},
	"vault":           {"a", "hashicorp", "vault"},
	"kubernetes":      {"a", "kubernetes", "kubernetes"},
	"docker":          {"a", "docker", "docker"},
	"vcenter":         {"a", "vmware", "vcenter_server"},
	"vcenter server":  {"a", "vmware", "vcenter_server"},

	// Databases, queues and search.
	"mysql":      {"a", "oracle", "mysql"},
	"mariadb":    {"a", "mariadb", "mariadb"},
	"postgresql": {"a", "postgresql", "postgresql"},
	"postgres":   {"a", "postgresql", "postgresql"},
	"mongodb":    {"a", "mongodb", "mongodb"},
	"redis":      {"a", "redis", "redis"},
	"memcached":  {"a", "memcached", "memcached"},
	"sql server": {"a", "microsoft", "sql_server"},
	"mssql":      {"a", "microsoft", "sql_server"},
	"couchdb":    {"a", "apache", "couchdb"},
	"cassandra":  {"a", "apache", "cassandra"},
	"influxdb":   {"a", "influxdata", "influxdb"},
	"rabbitmq":   {"a", "vmware", "rabbitmq"},
	"kafka":      {"a", "apache", "kafka"},
	"activemq":   {"a", "apache", "activemq"},
	"solr":       {"a", "apache", "solr"},
	"zookeeper":  {"a", "apache", "zookeeper"},

	// Network services.
	"openssh":   {"a", "openbsd", "openssh"},
	"dropbear":  {"a", "dropbear_ssh_project", "dropbear_ssh"},
	"vsftpd":    {"a", "vsftpd_project", "vsftpd"},
	"proftpd":   {"a", "proftpd", "proftpd"},
	"pure-ftpd": {"a", "pureftpd", "pure-ftpd"},
	"exim":      {"a", "exim", "exim"},
	"postfix":   {"a", "postfix", "postfix"},
	"dovecot":   {"a", "dovecot", "dovecot"},
	"sendmail":  {"a", "sendmail", "sendmail"},
	"bind":      {"a", "isc", "bind"},
	"dnsmasq":   {"a", "thekelleys", "dnsmasq"},
	"samba":     {"a", "samba", "samba"},
	"openvpn":   {"a", "openvpn", "openvpn"},

	// Operating systems and appliance firmware.
	"linux kernel": {"o", "linux", "linux_kernel"},
	"fortios":      {"o", "fortinet", "fortios"},
	"pan-os":       {"o", "paloaltonetworks", "pan-os"},
	"esxi":         {"o", "vmware", "esxi"},
	"cisco ios":    {"o", "cisco", "ios"},
	"ios xe":       {"o", "cisco", "ios_xe"},
	"routeros":     {"o", "mikrotik", "routeros"},
}

// productKey reduces a product name to the form the table is keyed by.
func productKey(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.NewReplacer("_", " ", "-iis", " iis").Replace(name)
	return strings.Join(strings.Fields(name), " ")
}

// LookupProduct returns the CPE name of a product by one of the names it goes
// by.
func LookupProduct(name string) (Product, bool) {
	key := productKey(name)
	if p, ok := known[key]; ok {
		return p, true
	}
	// "pure-ftpd" and "pan-os" are keyed with their hyphen; a name written
	// with spaces or hyphens the other way round is tried both ways.
	if p, ok := known[strings.ReplaceAll(key, " ", "-")]; ok {
		return p, true
	}
	if p, ok := known[strings.ReplaceAll(key, "-", " ")]; ok {
		return p, true
	}
	return Product{}, false
}

// KnownProducts returns the number of names in the table.
func KnownProducts() int { return len(known) }

// Technology is a product and version read out of a banner or a header.
type Technology struct {
	Name    string // as written in the text
	Version string // "" when the text gives none
	Product Product
	Known   bool // Product is set
	// Packaged says the text names a distribution's package of the product.
	// Distributions fix a vulnerability without changing the upstream
	// version, so a version match on such a package may already be patched.
	Packaged bool
}

var (
	// name/version, name_version, name version, name(version): the forms a
	// Server header, an SSH banner and a scanner's product column use.
	reTechToken = regexp.MustCompile(`(?i)([a-z][a-z0-9.+!-]*(?:[ -][a-z][a-z0-9.+!]*){0,3})[/_ (]v?(\d+(?:\.\d+)*[a-z0-9.-]*)`)
	rePackaged  = regexp.MustCompile(`(?i)ubuntu|debian|\bdeb\d|\.el\d|centos|red ?hat|rhel|fedora|\.fc\d|suse|alpine|amzn|~bpo|\+deb`)
)

const maxTechnologyText = 512

// ParseTechnology reads the products and versions out of a banner, a Server
// or X-Powered-By header, or a scanner's product column: "Apache/2.4.49
// (Unix) OpenSSL/1.1.1f", "OpenSSH_8.2p1 Ubuntu-4ubuntu0.5", "nginx 1.18.0".
// A name the table does not know is returned with Known unset. A bare product
// name with no version ("nginx") is returned as one technology.
func ParseTechnology(text string) []Technology {
	text = strings.TrimSpace(text)
	if len(text) > maxTechnologyText {
		text = text[:maxTechnologyText]
	}
	if text == "" {
		return nil
	}
	packaged := rePackaged.MatchString(text)
	var out []Technology
	seen := map[string]bool{}
	for _, m := range reTechToken.FindAllStringSubmatch(text, 8) {
		name, version := strings.TrimSpace(m[1]), strings.TrimRight(m[2], ".-")
		// A longer name may have swallowed a word that is not part of it
		// ("Unix OpenSSL"): try the whole of it, then its last words.
		words := strings.Fields(strings.ReplaceAll(name, "-", " "))
		tech := Technology{Name: name, Version: version, Packaged: packaged}
		for from := 0; from < len(words); from++ {
			if p, ok := LookupProduct(strings.Join(words[from:], " ")); ok {
				tech.Name, tech.Product, tech.Known = strings.Join(words[from:], " "), p, true
				break
			}
		}
		if !tech.Known {
			if p, ok := LookupProduct(name); ok {
				tech.Product, tech.Known = p, true
			}
		}
		key := productKey(tech.Name) + " " + version
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, tech)
	}
	if len(out) == 0 {
		tech := Technology{Name: text, Packaged: packaged}
		tech.Product, tech.Known = LookupProduct(text)
		out = append(out, tech)
	}
	return out
}
