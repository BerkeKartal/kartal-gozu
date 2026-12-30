package slo

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/BerkeKartal/kartal-gozu/internal/dashboard"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

// Dashboard is a page of the SLOs' metrics, to be saved among the others
// and changed like any of them; its words are Turkish when lang is tr.
func Dashboard(lang string) settings.Dashboard {
	say := func(en, tr string) string {
		if lang == "tr" {
			return tr
		}
		return en
	}
	query := func(expr, legend string) []json.RawMessage {
		b, _ := json.Marshal([]any{expr, legend, 0})
		return []json.RawMessage{b}
	}
	level := func(v float64) *float64 { return &v }
	const of = `{slo=~"$slo"}`
	return settings.Dashboard{
		Title: say("SLOs and error budgets", "SLO ve hata bütçesi"),
		Description: say("How much of each SLO's error budget is left and how fast it burns. SLOs are added on the Alerts page.",
			"Her SLO’nun hata bütçesinden ne kaldığı ve ne hızla tükendiği. SLO’lar Uyarılar sayfasında eklenir."),
		Range:     "7d",
		Refresh:   60,
		Variables: []settings.Variable{{Name: "slo", Title: "SLO", Label: "slo", Match: MetricSLI, Multi: true, All: true}},
		Panels: []settings.Panel{
			{Title: say("SLI now", "Şu anki SLI"), Type: "stat", W: 4, H: 3, Unit: "percentUnit", Reduce: "now", Queries: query(MetricSLI+of, "{{slo}}")},
			// Less is worse: the thresholds fall.
			{Title: say("Error budget left", "Kalan hata bütçesi"), Type: "stat", W: 4, H: 3, Unit: "percentUnit", Reduce: "now",
				Warn: level(0.25), Crit: level(0), Queries: query(MetricRemaining+of, "{{slo}}")},
			{Title: say("Burn rate, last hour", "Burn rate, son 1 saat"), Type: "stat", W: 4, H: 3, Unit: "none", Reduce: "now",
				Warn: level(limits[1].above), Crit: level(limits[0].above), Queries: query(MetricBurnRate+`{slo=~"$slo",window="1h"}`, "{{slo}}")},
			{Title: say("Error budget over time", "Hata bütçesinin zaman içindeki değişimi"), Type: "graph", W: 12, H: 5, Unit: "percentUnit",
				Queries: query(MetricRemaining+of, "{{slo}}")},
			// Its axis begins at zero, where an SLI is a flat line at the top.
			{Title: say("Error rate (1 − SLI)", "Hata oranı (1 − SLI)"), Type: "graph", W: 6, H: 4, Unit: "percentUnit", Queries: query("1 - "+MetricSLI+of, "{{slo}}")},
			{Title: say("Burn rate, last hour", "Burn rate, son 1 saat"), Type: "graph", W: 6, H: 4, Unit: "none",
				Queries: query(MetricBurnRate+`{slo=~"$slo",window="1h"}`, "{{slo}}")},
			{Title: say("Error budget of each SLO", "SLO’ların hata bütçesi"), Type: "table", W: 7, H: 4, Unit: "percentUnit",
				Queries: query("max by (slo) ("+MetricRemaining+of+")", "{{slo}}")},
			{Title: say("How to read it", "Nasıl okunur"), Type: "text", W: 5, H: 4, Text: say(
				"- **SLI**: the part of the requests that went well over the SLO's window.\n"+
					"- **Error budget**: what may fail. At 99.9%, one request in a thousand; 0% left means that it is used up, below that the promise is broken.\n"+
					"- **Burn rate**: at 1 the budget lasts exactly the window. Past 14.4 (over 1 hour and 5 minutes) is critical, past 6 (over 6 hours and 30 minutes) a warning.\n"+
					"- Without traffic there is no value, rather than 100%.",
				"- **SLI**: SLO’nun penceresinde başarılı olan isteklerin oranı.\n"+
					"- **Hata bütçesi**: hata yapma payı. %99,9 hedefte bin istekten biridir; %0 bütçe bitti, altı söz tutulmadı demektir.\n"+
					"- **Burn rate**: 1 ise bütçe tam pencere kadar yeter. 14,4’ün üstü (1 saat ve 5 dakikada) kritik, 6’nın üstü (6 saat ve 30 dakikada) uyarıdır.\n"+
					"- Trafik yoksa %100 değil, hiç değer görünmez.")},
		},
	}
}

// DashboardID is the dashboard that was made for the SLOs, if it is still
// there.
func (m *Monitor) DashboardID() string {
	all := m.keeper.Get()
	for _, d := range all.Dashboards {
		if d.ID == all.SLODashboard {
			return d.ID
		}
	}
	return ""
}

// MakeDashboard saves the SLOs' dashboard, unless it is there already. With
// once it is not made again after someone removed it.
func (m *Monitor) MakeDashboard(ctx context.Context, all *dashboard.Manager, lang, user string, once bool) (d settings.Dashboard, made bool, err error) {
	m.edit.Lock()
	defer m.edit.Unlock()
	if id := m.DashboardID(); id != "" {
		d, _ = all.Get(id)
		return d, false, nil
	}
	if once && m.keeper.Get().SLODashboard != "" {
		return d, false, nil
	}
	if !m.Kept() {
		return d, false, invalid(errors.New("this server keeps no metrics, so there is nothing for a dashboard to show"))
	}
	if d, err = all.Add(ctx, Dashboard(lang), user); err != nil {
		return d, false, err
	}
	if _, err = m.keeper.Update(ctx, func(s *settings.Settings) error {
		s.SLODashboard = d.ID
		return nil
	}); err != nil {
		// Not known to be the SLOs', it would be made once more next time.
		all.Remove(context.WithoutCancel(ctx), d.ID, func(settings.Dashboard) bool { return true })
		return d, false, err
	}
	return d, true, nil
}
