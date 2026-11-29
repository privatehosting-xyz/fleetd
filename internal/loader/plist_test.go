package loader

import (
	"strings"
	"testing"

	"github.com/privatehosting-xyz/fleetd/internal/seatbelt"
)

const testLabel = "xyz.privatehosting.fleet-web"

func goodJob() *job {
	return &job{
		label: testLabel, user: "fleet-web", group: "fleet-web",
		args:      []string{seatbelt.SandboxExec, "-p", seatbelt.ServiceProfile, "/opt/fleet/web/bin/web", "--config", "a & <b>"},
		env:       [][2]string{{"MODE", `a & "b" <c>`}, {"PORT", "8080"}},
		runAtLoad: true, keepAlive: "on-failure", workDir: "/", umask: 0o77,
	}
}

func TestCheckAccepts(t *testing.T) {
	for _, ka := range []string{"true", "false", "on-failure"} {
		j := goodJob()
		j.keepAlive = ka
		b := render(j)
		canon, word := Check(b, testLabel)
		if word != "" || string(canon) != string(b) {
			t.Fatalf("keepalive %s: %q\n%s", ka, word, canon)
		}
	}
	// The program, user and environment names the recipe package allows.
	for _, f := range []func(*job){
		func(j *job) { j.args[3] = "/opt/fleet/web/web" },
		func(j *job) { j.args = j.args[:4] },
		func(j *job) { j.args[3] = "/opt/fleet/web/datax/web" },
		func(j *job) { j.args[3] = "/opt/fleet/web/bin/data" },
		func(j *job) { j.args[3] = "/opt/fleet/web" + strings.Repeat("/d", 13) },
		func(j *job) { j.user, j.group = "fleet-web-db", "fleet-web-db" },
		func(j *job) {
			j.user, j.group = "fleet-web-"+strings.Repeat("a", 22), "fleet-web-"+strings.Repeat("a", 22)
		},
		func(j *job) {
			j.env = append(j.env, [2]string{"_X_DYLD_", "1"}, [2]string{strings.Repeat("A", 64), "1"})
		},
	} {
		j := goodJob()
		f(j)
		b := render(j)
		if canon, word := Check(b, testLabel); word != "" || string(canon) != string(b) {
			t.Fatalf("%q refused: %s", b, word)
		}
	}
	// Comments, white space and an empty environment are allowed; the copy is canonical.
	j := goodJob()
	j.env = nil
	b := strings.Replace(string(render(j)), "<dict>\n", "<dict>\n<!-- a comment -->\n\n", 1)
	canon, word := Check([]byte(b), testLabel)
	if word != "" || string(canon) != string(render(j)) {
		t.Fatalf("%q\n%s", word, canon)
	}
}

// Every way a property list may differ from what fleetd writes is refused with its word.
func TestCheckRefuses(t *testing.T) {
	good := string(render(goodJob()))
	rep := func(old, new string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("no %q", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	mod := func(f func(*job)) string { j := goodJob(); f(j); return string(render(j)) }
	for name, c := range map[string]struct{ in, word string }{
		"label":       {mod(func(j *job) { j.label = "xyz.privatehosting.fleet-other" }), RefuseLabel},
		"root user":   {mod(func(j *job) { j.user, j.group = "root", "root" }), RefuseUser},
		"other group": {mod(func(j *job) { j.group = "wheel" }), RefuseUser},
		"bad user":    {mod(func(j *job) { j.user, j.group = "Fleet Web", "Fleet Web" }), RefuseUser},
		"no user":     {rep("\t<key>UserName</key>\n\t<string>fleet-web</string>\n", ""), RefuseKey},
		"no sandbox":  {mod(func(j *job) { j.args = []string{"/opt/fleet/web/bin/web", "-p", "x", "y"} }), RefuseProgram},
		"no -p":       {mod(func(j *job) { j.args[1] = "-f" }), RefuseProgram},
		"no program":  {mod(func(j *job) { j.args = j.args[:3] }), RefuseProgram},
		// The program itself must be one of the recipe's own, as the recipe package checks it.
		"second -p":        {mod(func(j *job) { j.args[3] = "-p" }), RefuseProgram},
		"-f":               {mod(func(j *job) { j.args[3] = "-f" }), RefuseProgram},
		"-D":               {mod(func(j *job) { j.args = append(j.args[:3], "-D", "X=1", "/opt/fleet/web/bin/web") }), RefuseProgram},
		"relative program": {mod(func(j *job) { j.args[3] = "opt/fleet/web/bin/web" }), RefuseProgram},
		"bare name":        {mod(func(j *job) { j.args[3] = "web" }), RefuseProgram},
		"system program":   {mod(func(j *job) { j.args[3] = "/bin/sh" }), RefuseProgram},
		"recipe dir":       {mod(func(j *job) { j.args[3] = "/opt/fleet/web" }), RefuseProgram},
		"other recipe":     {mod(func(j *job) { j.args[3] = "/opt/fleet/other/bin/web" }), RefuseProgram},
		"recipe prefix":    {mod(func(j *job) { j.args[3] = "/opt/fleet/webx/bin/web" }), RefuseProgram},
		"data dir":         {mod(func(j *job) { j.args[3] = "/opt/fleet/web/data" }), RefuseProgram},
		"in data dir":      {mod(func(j *job) { j.args[3] = "/opt/fleet/web/data/bin/web" }), RefuseProgram},
		"dot dot":          {mod(func(j *job) { j.args[3] = "/opt/fleet/web/../../../bin/sh" }), RefuseProgram},
		"dot":              {mod(func(j *job) { j.args[3] = "/opt/fleet/web/./bin/web" }), RefuseProgram},
		"double slash":     {mod(func(j *job) { j.args[3] = "/opt/fleet/web//bin/web" }), RefuseProgram},
		"trailing slash":   {mod(func(j *job) { j.args[3] = "/opt/fleet/web/bin/" }), RefuseProgram},
		"hidden component": {mod(func(j *job) { j.args[3] = "/opt/fleet/web/.bin/web" }), RefuseProgram},
		"too deep":         {mod(func(j *job) { j.args[3] = "/opt/fleet/web" + strings.Repeat("/d", 14) }), RefuseProgram},
		"too long":         {mod(func(j *job) { j.args[3] = "/opt/fleet/web" + strings.Repeat("/"+strings.Repeat("a", 120), 5) }), RefuseProgram},
		// The user must be one of the recipe's own accounts.
		"other recipe user": {mod(func(j *job) { j.user, j.group = "fleet-other", "fleet-other" }), RefuseUser},
		"system user":       {mod(func(j *job) { j.user, j.group = "daemon", "daemon" }), RefuseUser},
		"user prefix":       {mod(func(j *job) { j.user, j.group = "fleet-webx", "fleet-webx" }), RefuseUser},
		"bad suffix":        {mod(func(j *job) { j.user, j.group = "fleet-web-", "fleet-web-" }), RefuseUser},
		"long user": {mod(func(j *job) {
			j.user, j.group = "fleet-web-"+strings.Repeat("a", 23), "fleet-web-"+strings.Repeat("a", 23)
		}), RefuseUser},
		// Environment names the recipe package refuses on macOS.
		"DYLD_INSERT_LIBRARIES": {mod(func(j *job) { j.env[0][0] = "DYLD_INSERT_LIBRARIES" }), RefuseEnv},
		"DYLD_LIBRARY_PATH":     {mod(func(j *job) { j.env = append(j.env, [2]string{"DYLD_LIBRARY_PATH", "/opt/fleet/web/data"}) }), RefuseEnv},
		"DYLD_":                 {mod(func(j *job) { j.env[0][0] = "DYLD_" }), RefuseEnv},
		"lower-case env":        {mod(func(j *job) { j.env[0][0] = "mode" }), RefuseEnv},
		"env digit first":       {mod(func(j *job) { j.env[0][0] = "1MODE" }), RefuseEnv},
		"env dash":              {mod(func(j *job) { j.env[0][0] = "MO-DE" }), RefuseEnv},
		"long env name":         {mod(func(j *job) { j.env[0][0] = strings.Repeat("A", 65) }), RefuseEnv},
		"other profile":         {mod(func(j *job) { j.args[2] = "(version 1)(allow default)" }), RefuseProfile},
		"profile prefix":        {mod(func(j *job) { j.args[2] = seatbelt.ServiceProfile + "(allow default)" }), RefuseProfile},
		"unknown key":           {rep("\t<key>Umask</key>", "\t<key>Sockets</key>\n\t<true/>\n\t<key>Umask</key>"), RefuseKey},
		"missing key":           {rep("\t<key>Umask</key>\n\t<integer>63</integer>\n", ""), RefuseKey},
		"duplicate key":         {rep("\t<key>Umask</key>", "\t<key>Label</key>\n\t<string>"+testLabel+"</string>\n\t<key>Umask</key>"), RefuseParse},
		"duplicate env":         {mod(func(j *job) { j.env = append(j.env, j.env[0]) }), RefuseParse},
		"env name =":            {mod(func(j *job) { j.env[0][0] = "A=B" }), RefuseParse},
		"non-ASCII":             {mod(func(j *job) { j.env[0][1] = "caf\u00e9" }), RefuseParse},
		"control char":          {mod(func(j *job) { j.args[3] = "a\tb" }), RefuseParse},
		"char reference":        {rep("<string>8080</string>", "<string>80&#10;80</string>"), RefuseParse},
		"attribute":             {rep("\t<dict>\n\t\t<key>MODE", "\t<dict a=\"1\">\n\t\t<key>MODE"), RefuseParse},
		"plist version":         {rep(`<plist version="1.0">`, `<plist version="2.0">`), RefuseParse},
		"namespace":             {rep(`<plist version="1.0">`, `<plist version="1.0" xmlns:x="u">`), RefuseParse},
		"prefixed":              {rep("<key>Label</key>", `<x:key xmlns:x="u">Label</x:key>`), RefuseParse},
		"other doctype":         {rep("PropertyList-1.0.dtd", "PropertyList-2.0.dtd"), RefuseParse},
		"entity":                {rep(`<plist version="1.0">`, `<!ENTITY e "x"><plist version="1.0">`), RefuseParse},
		"late directive":        {rep("<dict>\n", "<dict>\n<!DOCTYPE x>\n"), RefuseParse},
		"late proc inst":        {rep("<dict>\n", "<dict>\n<?xml version=\"1.0\"?>\n"), RefuseParse},
		"other proc inst":       {rep(`<plist version="1.0">`, `<?php x ?><plist version="1.0">`), RefuseParse},
		"text":                  {rep("\t<key>Umask</key>", "\tword\n\t<key>Umask</key>"), RefuseParse},
		"trailing data":         {good + "<plist/>", RefuseParse},
		"trailing text":         {good + "x", RefuseParse},
		"two dicts":             {rep("</dict>\n</plist>", "</dict>\n<dict></dict>\n</plist>"), RefuseParse},
		"not xml":               {"{}", RefuseParse},
		"empty":                 {"", RefuseParse},
		"cut short":             {good[:len(good)/2], RefuseParse},
		"wrong type":            {rep("<integer>63</integer>", "<string>63</string>"), RefuseParse},
		"umask octal":           {rep("<integer>63</integer>", "<integer>077</integer>"), RefuseParse},
		"umask":                 {mod(func(j *job) { j.umask = 0o22 }), RefuseKey},
		"workdir":               {mod(func(j *job) { j.workDir = "/tmp" }), RefuseKey},
		"run at load":           {rep("<key>RunAtLoad</key>\n\t<true/>", "<key>RunAtLoad</key>\n\t<false/>"), RefuseKey},
		"keepalive exit":        {rep("<key>SuccessfulExit</key>\n\t\t<false/>", "<key>SuccessfulExit</key>\n\t\t<true/>"), RefuseKey},
		"keepalive other":       {rep("<key>SuccessfulExit</key>", "<key>Crashed</key>"), RefuseKey},
		"keepalive two": {rep("<key>SuccessfulExit</key>\n\t\t<false/>",
			"<key>SuccessfulExit</key>\n\t\t<false/>\n\t\t<key>Crashed</key>\n\t\t<false/>"), RefuseKey},
		"keepalive empty": {rep("\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>", "\t<dict></dict>"), RefuseKey},
		"array arg":       {rep("<string>--config</string>", "<array></array>"), RefuseParse},
		"size":            {good + "<!--" + strings.Repeat("x", maxPlist) + "-->", RefuseSize},
	} {
		if c.in == "" && name != "empty" {
			t.Fatalf("%s: no input", name)
		}
		if canon, word := Check([]byte(c.in), testLabel); word != c.word || canon != nil {
			t.Errorf("%s: %q, want %q", name, word, c.word)
		}
	}
}

func TestUnitLabel(t *testing.T) {
	for unit, want := range map[string]string{
		"fleet-web.service":                             testLabel,
		"fleet-web-api.service":                         testLabel + "-api",
		"fleet-web-api-v2.service":                      testLabel + "-api-v2",
		"fleet-ollama.service":                          "xyz.privatehosting.fleet-ollama",
		"fleet-web":                                     "",
		"web.service":                                   "",
		"fleet-.service":                                "",
		"fleet-Web.service":                             "",
		"fleet-web-.service":                            "",
		"fleet-web--a.service":                          "",
		"fleet-web-A.service":                           "",
		"fleet-web/../x.service":                        "",
		"fleet-web.service/x":                           "",
		"fleet-web.plist":                               "",
		"../fleet-web.service":                          "",
		"fleet-web .service":                            "",
		"fleet-web\x00.service":                         "",
		"fleetd.service":                                "",
		"fleetd-loader.service":                         "",
		"fleet-" + strings.Repeat("a", 80) + ".service": "",
		"": "",
	} {
		got, ok := UnitLabel(unit)
		if got != want || ok != (want != "") {
			t.Errorf("UnitLabel(%q) = %q %v, want %q", unit, got, ok, want)
		}
	}
}

func TestParseRequest(t *testing.T) {
	for in, want := range map[string]string{
		`{"op":"load","unit":"fleet-web.service"}`:                       "",
		`{"op":"unload","unit":"fleet-web.service"}` + "\n":              "",
		`{"op":"reload","unit":"fleet-web-api.service"}`:                 "",
		`{"op":"start","unit":"fleet-web.service"}`:                      RefuseRequest,
		`{"op":"LOAD","unit":"fleet-web.service"}`:                       RefuseRequest,
		`{"op":"load","unit":"fleet-web.service","x":1}`:                 RefuseRequest,
		`{"op":"load","unit":"fleet-web.service"}{}`:                     RefuseRequest,
		`{"op":"load","unit":"fleet-web.service"} x`:                     RefuseRequest,
		`{"op":"load","unit":1}`:                                         RefuseRequest,
		`["load","fleet-web.service"]`:                                   RefuseRequest,
		``:                                                               RefuseRequest,
		`{"op":"load","unit":"fleet-web.service","op":"x"}`:              RefuseRequest,
		`{"op":"load","unit":"` + strings.Repeat("a", maxRequest) + `"}`: RefuseRequest,
		`{"op":"load","unit":"/Library/LaunchDaemons/x.plist"}`:          RefuseUnit,
		`{"op":"load","unit":"fleet-web.service; reboot"}`:               RefuseUnit,
		`{"op":"load","unit":"fleetd.service"}`:                          RefuseOwnLabel,
		`{"op":"unload","unit":"fleetd-loader.service"}`:                 RefuseOwnLabel,
		`{"op":"load","unit":"fleetd"}`:                                  RefuseOwnLabel,
	} {
		_, label, word := parseRequest([]byte(in))
		if word != want || (want == "") != (label != "") {
			t.Errorf("parseRequest(%.60q) = %q %q, want %q", in, label, word, want)
		}
	}
}
