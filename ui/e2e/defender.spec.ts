import { expect } from "@playwright/test";
import { test } from "./helpers/playwright-test";

for (const width of [390,1440]) for (const theme of ["light","dark"]) {
  test(`Defender scopes evidence and requires confirmation · ${width} ${theme}`, async ({page},info) => {
    await page.setViewportSize({width,height:920});
    await page.addInitScript(mode => localStorage.setItem("agent-bom-theme",mode),theme);
    const errors:string[] = [];
    page.on("pageerror",error => errors.push(error.message));
    const events = ["read_invoice","list_invoices","export_records","read_invoice","read_invoice","list_invoices"].map((tool,i) => ({
      agent_id:"ledger-reader", identity_id:"finance-worker", tenant_id:"workspace", source_id:"gateway-1",
      event_id:"event-"+i, event_timestamp:"2026-06-08T11:32:10Z", ingested_at:"2026-06-08T11:32:11Z",
      ingest_ordinal:6-i, event_digest:String(i).repeat(64), session_id:"run-27", upstream:"billing",tool,
      event_type:i===2 ? "gateway.tool_call.blocked":"gateway.tool_call.allowed",decision:i===2?"deny":"allow",
      profile_id:"billing-read",policy_ids:["finance@7"],profile_revision:2,reason_code:i===2?"scope_limit":"",
    }));
    const changes:unknown[]=[];
    let saved = false;
    await page.route("**/v1/**",route => {
      const request=route.request(),path=new URL(request.url()).pathname;
      if (path === "/v1/auth/me") return route.fulfill({json:{authenticated:true,auth_required:false,
        tenant_id:"workspace",role:"admin",role_summary:{capabilities:["fleet.manage"]},memberships:[],configured_modes:[],recommended_ui_mode:"no_auth"}});
      if (path.endsWith("/defender/cases")) {
        if (request.method() === "POST") {
          expect(request.postDataJSON()).toEqual({ordinal:4,digest:"2".repeat(64),finding_id:"issue-a"});
          saved = true;
          return route.fulfill({json:{tenant_id:"workspace",event_id:"event-2",agent_id:"ledger-reader",tool:"export_records",outcome:"not_quarantined"}});
        }
        return route.fulfill({json:{tenant_id:"workspace",durable:true,more:false,records:saved ? [{
          id:"receipt",resolved_by_scan_id:"scan-b",ordinal:4,event_id:"event-2",agent_id:"ledger-reader",tool:"export_records",finding_id:"issue-a",
          record_hash:"2".repeat(64),captured_at:"2026-06-08T11:36:30Z",decision:"deny",outcome:"not_quarantined"
        }] : []}});
      }
      if (path === "/v1/gateway/defender") return route.fulfill({json:{tenant_id:"workspace",events,older_than:null,ai_enabled:false}});
      if (path === "/v1/fleet/ledger-reader") return route.fulfill({json:{tenant_id:"workspace",agent_id:"ledger-reader",
        owner:"Finance",name:"Invoice reader",lifecycle_state:changes.length ? "quarantined":"approved",updated_at:"revision-1"}});
      if (path.endsWith("/contain")) {
        changes.push(request.postDataJSON());
        return route.fulfill({json:{retest_required:true}});
      }
      if (path.endsWith("/retest")) return route.fulfill({json:{tenant_id:"workspace",event_id:"event-2",agent_id:"ledger-reader",
        tool:"export_records",target_denied:true,control_allowed:true,outcome:"policy_verified",checked_at:"2026-06-08T11:36:30Z"}});
      return route.fulfill({status:404,json:{detail:"Outside test scope"}});
    });
    await page.goto("/runtime?tab=defender");
    const panel = page.getByRole("region",{name:"Defender investigation"});
    await expect(panel.getByText("Invoice reader")).toBeVisible();
    await expect(panel.getByRole("button",{name:/export_records/})).toHaveAttribute("aria-pressed","true");
    await expect(panel.getByText("scope_limit")).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBeTruthy();
    await page.screenshot({path:info.outputPath("first.png")});
    await panel.getByRole("button",{name:"Next records"}).click();
    await expect(panel.getByText("5–6 of 6 records")).toBeVisible();
    await panel.getByRole("button",{name:"Previous records"}).click();
    await panel.getByRole("button",{name:/export_records/}).click();
    await panel.getByText("Link finding").click();
    await panel.getByLabel("Finding record ID").fill("issue-a");
    await panel.getByRole("button",{name:"Retest and save"}).click();
    await expect(panel.getByText("Investigation recorded")).toBeVisible();
    await page.reload();
    await panel.getByRole("button",{name:"Investigations"}).click();
    await expect(panel.getByRole("link",{name:"issue-a"})).toHaveAttribute("href","/findings?finding=issue-a");
    await panel.getByRole("button",{name:"Review event #4"}).click();
    await expect(panel.getByText("Current owner · Finance")).toBeVisible();
    await expect(panel.getByText(/Finding resolved by scan · scan-b/)).toBeVisible();
    await page.screenshot({path:info.outputPath("cases.png")});
    await panel.getByRole("button",{name:"Activity",exact:true}).click();
    await panel.getByText("Response & retest").click();
    await panel.getByText("Quarantine this fleet agent").click();
    const confirm=panel.getByRole("button",{name:"Confirm quarantine"});
    await expect(confirm).toBeDisabled();
    expect(changes).toHaveLength(0);
    await panel.getByLabel("Type the agent ID to confirm").fill("ledger-reader");
    await confirm.click();
    await expect(panel.getByText(/Quarantine requested/)).toBeVisible();
    expect(changes).toEqual([{agent_id:"ledger-reader",updated_at:"revision-1",ordinal:4,digest:"2".repeat(64)}]);
    await panel.getByText("Retest quarantine policy").click();
    await expect(panel.getByText("Isolated policy verified")).toBeVisible();
    await panel.getByRole("button",{name:/list_invoices/}).click();
    await expect(panel.getByText("Isolated policy verified")).toHaveCount(0);
    expect(errors).toEqual([]);
  });
}
