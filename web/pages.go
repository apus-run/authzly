package web

const htmxConfig = `{"historyEnabled":false,"historyCacheSize":0,"allowEval":false,"allowScriptTags":false,"includeIndicatorStyles":false,"selfRequestsOnly":true,"timeout":30000}`

type consolePage struct {
	ID    string
	Title string
	Group string
	Icon  string
}

const (
	groupPermissions = "权限管理"
	groupPolicies    = "策略与发布"
)

var consolePages = []consolePage{
	{"overview", "租户概览", "工作台", "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z"},
	{"subjects", "主体授权", groupPermissions, "M12 8a4 4 0 1 1-8 0 4 4 0 0 1 8 0 M2 20a6 6 0 0 1 12 0 M16 10l2 2 4-5"},
	{"roles", "角色与继承", groupPermissions, "M9 3h6v5H9z M12 8v5 M5 16v-3h14v3 M2 16h6v5H2z M16 16h6v5h-6z"},
	{"attributes", "托管属性", groupPermissions, "M3 4h9l9 9-8 8-10-10z M9 9a1 1 0 1 0-2 0 1 1 0 1 0 2 0"},
	{"resources", "资源与动作", groupPolicies, "M3 7l9-5 9 5v10l-9 5-9-5z M3 7l9 5 9-5 M12 12v10"},
	{"matrix", "权限矩阵", groupPolicies, "M3 3h18v18H3z M3 9h18 M3 15h18 M9 3v18 M15 3v18"},
	{"policies", "策略编辑", groupPolicies, "M13 4H4v17h16v-9 M10 15l1-4 8-8 3 3-8 8z"},
	{"history", "版本历史", groupPolicies, "M3 4v6h6 M3 10a9 9 0 1 1 2 8 M12 7v5l4 2"},
	{"debug", "授权调试", "检查与追溯", "M17 10.5a7 7 0 1 1-14 0 7 7 0 0 1 14 0 M15.5 15.5L21 21 M8 11l2 2 3-4"},
	{"audit", "决策审计", "检查与追溯", "M8 5H4v16h16V5h-4 M8 3h8v4H8z M8 12h8 M8 16h5"},
	{"tenants", "租户管理", "平台管理", "M4 21V3h11v18 M15 10h5v11 M2 21h20 M8 7h3 M8 11h3 M8 15h3"},
	{"apps", "应用凭证", "平台管理", "M14 11a6 6 0 1 0-3 3l2 2h3v3h3v2h3v-3z M8 8h.1"},
}

func findConsolePage(id string) (consolePage, bool) {
	for _, page := range consolePages {
		if page.ID == id {
			return page, true
		}
	}
	return consolePage{}, false
}
