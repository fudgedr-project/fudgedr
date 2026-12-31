package cli

import (
	"embed"
	"fmt"
)

//go:embed iamtemplates/*.json
var iamTemplateFS embed.FS

var iamTemplateFiles = map[string]string{
	"coordinator": "coordinator.json",
	"peer":        "peer.json",
	"drill":       "drill.json",
	"live-target": "live-target.json",
	"operator-ro": "operator-read-only.json",
}

var iamPolicyTemplates = mustLoadIAMTemplates()

func mustLoadIAMTemplates() map[string]string {
	templates := make(map[string]string, len(iamTemplateFiles))
	for role, file := range iamTemplateFiles {
		data, err := iamTemplateFS.ReadFile("iamtemplates/" + file)
		if err != nil {
			panic(fmt.Sprintf("load IAM template %s: %v", file, err))
		}
		templates[role] = string(data)
	}
	return templates
}
