"use strict";

const data = window.AUTHWATCH_DATA;
const byId = (id) => document.getElementById(id);
const formatNumber = (value) => new Intl.NumberFormat("en-CA").format(value);
const sourceNames = {
  authentication: "Authentication",
  file_integrity: "File integrity",
  correlation: "Correlation",
};
const ruleNames = {
  "AUTH-001": "Repeated login failures",
  "AUTH-002": "Multi-account failures",
  "AUTH-003": "Possible account compromise",
  "AUTH-004": "Possible password spraying",
  "AUTH-005": "Possible distributed guessing",
  "AUTH-006": "Unusual login country",
  "AUTH-007": "Unfamiliar reported device",
  "FIM-001": "File integrity change",
  "CORR-001": "Authentication + file integrity",
};
const severityOrder = {critical: 0, high: 1, medium: 2, low: 3};
const PAGE_SIZE = 12;
let selectedId = null;
let eventPage = 0;

function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

function setText(id, value) {
  byId(id).textContent = value;
}

function titleCase(value) {
  return value.charAt(0).toUpperCase() + value.slice(1);
}

function displayDate(date) {
  return new Intl.DateTimeFormat("en-CA", {
    month: "short", day: "numeric", timeZone: "UTC",
  }).format(new Date(date.slice(0, 10) + "T00:00:00Z"));
}

function badge(value, label) {
  return node("span", "badge " + value.toLowerCase(), label || titleCase(value));
}

function renderOverview() {
  const overview = data.overview;
  const date = data.dataset;
  const advanced = date.profile === "advanced";
  setText("dataset-profile", advanced ? "Advanced synthetic dataset" : "Classic synthetic dataset");
  const year = date.end.slice(0, 4);
  setText("date-range", displayDate(date.start) + " – " + displayDate(date.end) + ", " + year);
  setText("metric-auth", formatNumber(overview.authentication_events));
  setText("metric-auth-note", formatNumber(overview.successful) + " successful sign-ins");
  setText("metric-failed", formatNumber(overview.failed));
  setText("metric-failed-note", (100 * overview.failed / overview.authentication_events).toFixed(2) + "% failure rate");
  setText("metric-findings", formatNumber(overview.findings));
  const high = data.findings.filter((item) => ["high", "critical"].includes(item.severity)).length;
  setText("metric-findings-note", formatNumber(high) + " high or critical");
  if (high > 0) byId("metric-findings-note").classList.add("emphasis");
  setText("metric-integrity", formatNumber(overview.integrity_events));
  const monitored = overview.integrity_hosts;
  setText("metric-integrity-note", formatNumber(monitored) + " monitored host" + (monitored === 1 ? "" : "s"));

  const body = byId("daily-data");
  for (const day of overview.daily) {
    const row = node("tr");
    for (const value of [day.date, formatNumber(day.successful), formatNumber(day.failed),
      formatNumber(day.successful + day.failed)]) row.append(node("td", "", value));
    body.append(row);
  }
  renderChart("failed");

  const sources = byId("failure-sources");
  const maximum = overview.failure_sources[0]?.failed || 1;
  for (const source of overview.failure_sources) {
    const row = node("div", "source-row");
    const track = node("div", "source-track");
    const fill = node("div", "source-fill");
    fill.style.setProperty("--source-width", (source.failed / maximum * 100) + "%");
    track.setAttribute("aria-hidden", "true");
    track.append(fill);
    row.append(node("span", "ip", source.source_ip), track, node("span", "source-count", formatNumber(source.failed)));
    sources.append(row);
  }
}

function renderChart(mode) {
  const daily = data.overview.daily;
  const values = daily.map((day) => mode === "failed" ? day.failed : day.failed + day.successful);
  const rawStep = Math.max(...values, 1) / 4;
  const magnitude = 10 ** Math.floor(Math.log10(rawStep));
  const step = [1, 2, 2.5, 5, 10].find((value) => value * magnitude >= rawStep) * magnitude;
  const maximum = step * 4;
  const chart = byId("trend-chart");
  const y = node("div", "chart-y");
  const grid = node("div", "chart-grid");
  const bars = node("div", "chart-bars");
  const x = node("div", "chart-x");
  for (let index = 0; index <= 4; index += 1) {
    const top = (100 - index * 25) + "%";
    const label = node("span", "", formatNumber(index * step));
    label.style.top = top;
    y.append(label);
    const line = node("div", "chart-line");
    line.style.top = top;
    grid.append(line);
  }
  values.forEach((value, index) => {
    const bar = node("div", "chart-bar");
    bar.style.setProperty("--bar-height", (value / maximum * 100) + "%");
    bar.title = daily[index].date + ": " + formatNumber(value);
    bars.append(bar);
    if (index === 0 || index === daily.length - 1 || index % Math.max(4, Math.floor(daily.length / 4)) === 0) {
      const label = node("span", "", displayDate(daily[index].date));
      label.style.left = ((index + .5) / daily.length * 100) + "%";
      x.append(label);
    }
  });
  grid.append(bars);
  chart.replaceChildren(y, grid, x);
  chart.setAttribute("aria-label", "Daily " + (mode === "failed" ? "failed sign-ins" : "authentication activity")
    + ". Daily counts are available in the data table.");
  setText("chart-key-label", mode === "failed" ? "Failed sign-ins" : "All authentication events");
  byId("chart-failed").setAttribute("aria-pressed", String(mode === "failed"));
  byId("chart-total").setAttribute("aria-pressed", String(mode === "total"));
}

function fillFilter(id, values, label) {
  const select = byId(id);
  for (const value of values) {
    const option = node("option", "", label(value));
    option.value = value;
    select.append(option);
  }
}

function findingSubject(finding) {
  const evidence = finding.evidence;
  if (evidence.path) return (evidence.change_type || "Change") + " · " + evidence.path;
  if (evidence.distinct_sources !== undefined) return evidence.username + " · " + evidence.distinct_sources + " source IPs";
  if (evidence.country !== undefined) return evidence.username + " · " + evidence.country;
  if (evidence.device !== undefined) return evidence.username + " · " + evidence.device;
  if (evidence.username) return evidence.username + " · " + evidence.source_ip;
  if (evidence.targeted_accounts !== undefined) return evidence.targeted_accounts + " accounts · " + evidence.source_ip;
  return finding.host;
}

function orderedFindings() {
  return [...data.findings].sort((left, right) =>
    (severityOrder[left.severity] - severityOrder[right.severity]) ||
    right.timestamp.localeCompare(left.timestamp) || left.rule_id.localeCompare(right.rule_id) ||
    left.finding_id.localeCompare(right.finding_id));
}

function resetFilters() {
  for (const id of ["severity-filter", "source-filter", "rule-filter", "technique-filter"]) byId(id).value = "";
}

function selectFinding(id) {
  selectedId = id;
  for (const row of byId("finding-list").querySelectorAll(".finding-row")) {
    row.setAttribute("aria-pressed", String(row.dataset.findingId === id));
  }
  renderDetail(data.findings.find((item) => item.finding_id === id));
}

function focusEvidence() {
  const panel = byId("finding-details");
  panel.focus({preventScroll: true});
  if (window.matchMedia("(max-width: 1120px)").matches) {
    panel.scrollIntoView({block: "start"});
  }
}

function renderFindings() {
  const severity = byId("severity-filter").value;
  const source = byId("source-filter").value;
  const rule = byId("rule-filter").value;
  const technique = byId("technique-filter").value;
  const findings = orderedFindings().filter((item) =>
    (!severity || item.severity === severity) && (!source || item.source === source) &&
    (!rule || item.rule_id === rule) && (!technique ||
      (item.mitre_attack || []).some((mapping) => mapping.technique_id === technique)));
  setText("finding-count", formatNumber(findings.length) + " of " + formatNumber(data.findings.length) + " findings");
  const list = byId("finding-list");
  list.replaceChildren();
  if (!findings.length) {
    list.append(node("p", "empty-state", "No findings match these filters."));
    selectedId = null;
    renderDetail(null);
    return;
  }
  if (!findings.some((item) => item.finding_id === selectedId)) selectedId = findings[0].finding_id;
  for (const finding of findings) {
    const row = node("button", "finding-row");
    row.type = "button";
    row.dataset.findingId = finding.finding_id;
    row.setAttribute("aria-pressed", String(finding.finding_id === selectedId));
    row.setAttribute("aria-controls", "detail-content");
    const indicator = node("span", "finding-indicator " + finding.severity);
    indicator.setAttribute("aria-hidden", "true");
    const main = node("span", "finding-main");
    main.append(node("span", "finding-title", ruleNames[finding.rule_id] || finding.rule_id),
      node("span", "finding-meta", findingSubject(finding)));
    const aside = node("span", "finding-side");
    aside.append(badge(finding.severity), node("span", "finding-time", finding.timestamp.slice(5, 16)));
    row.append(indicator, main, aside);
    row.addEventListener("click", () => selectFinding(finding.finding_id));
    list.append(row);
  }
  renderDetail(findings.find((item) => item.finding_id === selectedId));
}

function description(finding) {
  const evidence = finding.evidence;
  if (finding.rule_id === "AUTH-001") {
    return formatNumber(evidence.failed_attempts) + " failed sign-ins to " + evidence.username + " from " + evidence.source_ip + " met the repeated failure rule.";
  }
  if (finding.rule_id === "AUTH-002") {
    return evidence.source_ip + " failed against " + formatNumber(evidence.targeted_accounts) + " distinct accounts in the detection window.";
  }
  if (finding.rule_id === "AUTH-003") {
    return "A success for " + evidence.username + " from " + evidence.source_ip + " followed at least " + formatNumber(evidence.failed_attempts) + " failures in the qualifying sequence.";
  }
  if (finding.rule_id === "AUTH-004") {
    return formatNumber(evidence.targeted_accounts) + " accounts received a total of " + formatNumber(evidence.failed_attempts) +
      " failed attempts from " + evidence.source_ip + ", with at most " + evidence.observed_max_attempts_per_account + " attempts per account. Attempted passwords are not observed.";
  }
  if (finding.rule_id === "AUTH-005") {
    return formatNumber(evidence.distinct_sources) + " reported source IPs generated " + formatNumber(evidence.failed_attempts) +
      " failed attempts against " + evidence.username + " within the rolling window.";
  }
  if (finding.rule_id === "AUTH-006" || finding.rule_id === "AUTH-007") {
    return evidence.interpretation;
  }
  if (finding.rule_id === "FIM-001") {
    return "A baseline comparison observed a " + evidence.change_type.toLowerCase() + " file on " + finding.host + ". Compare the saved and current digests.";
  }
  if (finding.rule_id === "CORR-001") {
    return "A file integrity difference was observed " + formatNumber(evidence.elapsed_seconds) + " seconds after a suspicious successful login on the same host.";
  }
  return sourceNames[finding.source] + " finding.";
}

function evidencePair(grid, label, value, wide = false) {
  if (value === undefined) return;
  const item = node("div", wide ? "wide" : "");
  const representation = value === null ? "—" : Array.isArray(value) ? value.join(", ") : String(value);
  item.append(node("dt", "", label), node("dd", "", representation));
  grid.append(item);
}

function linkFinding(content, id, label) {
  const linked = data.findings.find((item) => item.finding_id === id);
  if (!linked) return;
  const button = node("button", "", label + " · " + linked.rule_id);
  button.type = "button";
  button.addEventListener("click", () => {
    resetFilters();
    selectedId = linked.finding_id;
    renderFindings();
    focusEvidence();
  });
  content.append(button);
}

function relatedEvents(finding) {
  const linked = [finding.finding_id, finding.evidence.authentication_finding_id, finding.evidence.integrity_finding_id];
  const evidenceTime = finding.evidence.successful_login;
  return data.events.filter((event) => {
    if (!event.finding_ids.some((id) => linked.includes(id)) &&
        !(event.context_finding_ids || []).includes(finding.finding_id)) return false;
    return finding.source !== "correlation" || event.kind === "file_integrity" ||
      !evidenceTime || event.timestamp <= evidenceTime;
  });
}

function eventDescription(event, ruleId) {
  if (event.kind === "file_integrity") return event.change_type + " · " + event.path;
  const context = ruleId === "AUTH-006" ? " · " + event.country : ruleId === "AUTH-007" ? " · " + event.device : "";
  return titleCase(event.status) + " · " + event.username + " · " + event.source_ip + context;
}

function renderDetail(finding) {
  const content = byId("detail-content");
  const selectedLink = byId("selected-evidence-link");
  content.replaceChildren();
  selectedLink.hidden = !finding;
  if (!finding) {
    content.append(node("p", "empty-state", "Select a finding to inspect its evidence."));
    return;
  }
  const evidence = finding.evidence;
  const title = ruleNames[finding.rule_id] || finding.rule_id;
  selectedLink.textContent = "View selected finding ↓";
  selectedLink.setAttribute("aria-label", "View evidence for " + title);
  const back = node("button", "back-to-findings", "↑ Back to findings");
  back.type = "button";
  back.addEventListener("click", () => {
    const row = [...byId("finding-list").children].find((item) => item.dataset.findingId === selectedId);
    if (row) row.focus();
  });
  const meta = node("div", "detail-meta");
  meta.append(node("span", "", finding.rule_id), badge(finding.severity), node("span", "", sourceNames[finding.source]));
  content.append(back, node("h3", "detail-title", title), meta,
    node("p", "detail-summary", finding.timestamp + " UTC · " + finding.host),
    node("p", "detail-description", description(finding)));
  const grid = node("dl", "evidence-grid");
  evidencePair(grid, "Host", finding.host);
  evidencePair(grid, "Source IP", evidence.source_ip);
  evidencePair(grid, "Account", evidence.username);
  evidencePair(grid, "Reported country", evidence.country);
  evidencePair(grid, "Reported device ID", evidence.device);
  evidencePair(grid, "Failed attempts", evidence.failed_attempts);
  evidencePair(grid, "Targeted accounts", evidence.targeted_accounts);
  evidencePair(grid, "Distinct source IPs", evidence.distinct_sources);
  evidencePair(grid, "Source IPs", evidence.source_ips, true);
  evidencePair(grid, "Highest attempts per account", evidence.observed_max_attempts_per_account);
  evidencePair(grid, "First failure (UTC)", evidence.first_failure);
  evidencePair(grid, "Last failure (UTC)", evidence.last_failure);
  evidencePair(grid, "Successful login (UTC)", evidence.successful_login);
  evidencePair(grid, "Window start", evidence.window_start || evidence.hour_bucket);
  evidencePair(grid, "Window end", evidence.window_end);
  evidencePair(grid, "Window (minutes)", evidence.window_minutes);
  evidencePair(grid, "Rule threshold", evidence.threshold);
  evidencePair(grid, "Account threshold", evidence.account_threshold);
  evidencePair(grid, "Attempts per account limit", evidence.max_attempts_per_account);
  evidencePair(grid, "Failure threshold", evidence.failure_threshold);
  evidencePair(grid, "Source IP threshold", evidence.source_threshold);
  evidencePair(grid, "Episode start", evidence.episode_start);
  evidencePair(grid, "Episode end", evidence.episode_end);
  evidencePair(grid, "Baseline lookback (days)", evidence.baseline_days);
  evidencePair(grid, "Baseline minimum successes", evidence.baseline_min_successes);
  evidencePair(grid, "Prior known successes", evidence.prior_known_successes);
  evidencePair(grid, "Last known success (UTC)", evidence.last_known_success);
  evidencePair(grid, "Baseline start (UTC)", evidence.baseline_start);
  evidencePair(grid, "Previously reported values", evidence.prior_values, true);
  if (Array.isArray(evidence.successful_logins) && evidence.successful_logins.length > 1) {
    evidencePair(grid, "Qualifying successes", evidence.successful_logins, true);
  }
  evidencePair(grid, "File observation (UTC)", evidence.file_change_observed_at);
  evidencePair(grid, "Elapsed seconds", evidence.elapsed_seconds);
  evidencePair(grid, "Changed file", evidence.path);
  evidencePair(grid, "Change type", evidence.change_type);
  evidencePair(grid, "Previous SHA-256", evidence.previous_sha256, true);
  evidencePair(grid, "Current SHA-256", evidence.current_sha256, true);
  let unpaired = null;
  for (const field of grid.children) {
    if (field.classList.contains("wide")) {
      if (unpaired) unpaired.classList.add("wide");
      unpaired = null;
    } else {
      unpaired = unpaired ? null : field;
    }
  }
  if (unpaired) unpaired.classList.add("wide");
  content.append(grid);
  if ((finding.mitre_attack || []).length) {
    content.append(node("h4", "detail-subheading", "Potential ATT&CK techniques"));
    const mappings = node("div", "mitre-list");
    for (const mapping of finding.mitre_attack) {
      mappings.append(node("span", "mitre-tag", mapping.technique_id + " · " + mapping.name));
    }
    content.append(mappings);
  }
  if (finding.source === "correlation") {
    content.append(node("h4", "detail-subheading", "Related findings"));
    const links = node("div", "link-findings");
    linkFinding(links, evidence.authentication_finding_id, "Suspicious login");
    linkFinding(links, evidence.integrity_finding_id, "File change");
    content.append(links);
  }
  const events = relatedEvents(finding);
  content.append(node("h4", "detail-subheading", "Investigation timeline · " + formatNumber(events.length) + " events"));
  if (events.length) {
    const timeline = node("ol", "timeline");
    timeline.tabIndex = 0;
    timeline.setAttribute("aria-label", "Investigation timeline");
    for (const event of events) {
      const isContext = (event.context_finding_ids || []).includes(finding.finding_id) &&
        !event.finding_ids.includes(finding.finding_id);
      const item = node("li", "timeline-entry");
      const dot = node("span", "timeline-dot " + (isContext ? "baseline-context" : (event.status || event.kind)));
      dot.setAttribute("aria-hidden", "true");
      const detail = node("div");
      detail.append(node("div", "timeline-time", event.timestamp + " UTC"),
        node("div", "timeline-description", eventDescription(event, finding.rule_id)));
      if (isContext) detail.append(node("span", "context-label", "Prior successful baseline"));
      item.append(dot, detail);
      timeline.append(item);
    }
    content.append(timeline);
  } else {
    content.append(node("p", "empty-state", "No matching source events are bundled for this finding."));
  }
  if (finding.source === "correlation") {
    content.append(node("p", "detail-note", evidence.interpretation ||
      "The scan timestamp does not establish when the change occurred or its cause."));
  } else if (finding.source === "file_integrity") {
    content.append(node("p", "detail-note", "The timestamp records when the scan observed the difference."));
  } else if (finding.rule_id === "AUTH-006" || finding.rule_id === "AUTH-007") {
    content.append(node("p", "detail-note", "The timeline includes at most five recent qualifying prior successes for context. The detector's baseline count reflects all eligible history."));
  }
}

function renderEvents() {
  const search = byId("event-search").value.trim().toLowerCase();
  const source = byId("event-source").value;
  const events = [...data.events].reverse().filter((event) =>
    (!source || event.kind === source) && (!search || [
      event.timestamp, event.username, event.source_ip, event.host, event.path, event.change_type, event.status,
      event.country, event.device,
    ].filter(Boolean).join(" ").toLowerCase().includes(search)));
  const maximumPage = Math.max(0, Math.ceil(events.length / PAGE_SIZE) - 1);
  eventPage = Math.min(eventPage, maximumPage);
  const offset = eventPage * PAGE_SIZE;
  const page = events.slice(offset, offset + PAGE_SIZE);
  const body = byId("event-rows");
  body.replaceChildren();
  for (const event of page) {
    const row = node("tr");
    const eventCell = node("td");
    eventCell.append(badge(event.status || "file_integrity", event.status ? titleCase(event.status) : event.change_type));
    if (!event.finding_ids.length && (event.context_finding_ids || []).length) {
      eventCell.append(node("span", "event-context-label", "Baseline context"));
    }
    const hash = event.current_sha256 || event.previous_sha256;
    row.append(
      node("td", "", event.timestamp), eventCell,
      node("td", "", event.username || event.path), node("td", "", event.host),
      node("td", "", event.source_ip ? event.source_ip + " · " + event.country + " · " + event.device :
        (hash ? "SHA-256 " + hash.slice(0, 12) + "…" : "Baseline scan")),
    );
    body.append(row);
  }
  if (!page.length) {
    const row = node("tr");
    const cell = node("td", "empty-state", "No matching events.");
    cell.colSpan = 5;
    row.append(cell);
    body.append(row);
  }
  setText("event-count", events.length
    ? (offset + 1) + "–" + (offset + page.length) + " of " + formatNumber(events.length) + " matching events"
    : "0 matching events");
  byId("previous-events").disabled = eventPage === 0;
  byId("next-events").disabled = eventPage >= maximumPage;
}

function initialize() {
  if (!data || data.schema_version !== 1 || !Array.isArray(data.findings) || !Array.isArray(data.events)) {
    byId("load-error").hidden = false;
    return;
  }
  renderOverview();
  fillFilter("severity-filter", Object.keys(severityOrder).filter((severity) =>
    data.findings.some((finding) => finding.severity === severity)), titleCase);
  fillFilter("source-filter", [...new Set(data.findings.map((finding) => finding.source))], (value) => sourceNames[value]);
  fillFilter("rule-filter", [...new Set(data.findings.map((finding) => finding.rule_id))].sort(),
    (value) => value + " · " + (ruleNames[value] || value));
  const techniques = new Map(data.findings.flatMap((finding) => (finding.mitre_attack || [])
    .map((mapping) => [mapping.technique_id, mapping.name])));
  fillFilter("technique-filter", [...techniques.keys()].sort(), (id) => id + " · " + techniques.get(id));
  selectedId = orderedFindings().find((finding) => finding.source === "correlation")?.finding_id || null;
  renderFindings();
  renderEvents();
  byId("chart-failed").addEventListener("click", () => renderChart("failed"));
  byId("chart-total").addEventListener("click", () => renderChart("total"));
  for (const id of ["severity-filter", "source-filter", "rule-filter", "technique-filter"]) {
    byId(id).addEventListener("change", renderFindings);
  }
  byId("reset-filters").addEventListener("click", () => { resetFilters(); renderFindings(); });
  byId("selected-evidence-link").addEventListener("click", (event) => {
    event.preventDefault();
    focusEvidence();
  });
  byId("event-search").addEventListener("input", () => { eventPage = 0; renderEvents(); });
  byId("event-source").addEventListener("change", () => { eventPage = 0; renderEvents(); });
  byId("previous-events").addEventListener("click", () => { eventPage -= 1; renderEvents(); });
  byId("next-events").addEventListener("click", () => { eventPage += 1; renderEvents(); });
  const navigationLinks = [...document.querySelectorAll(".nav-link")];
  const navigationSections = navigationLinks.map((link) => byId(link.hash.slice(1)));
  const pageMenu = byId("page-menu");
  const compactNavigation = window.matchMedia("(max-width: 960px)");
  function updateMenuLayout() { pageMenu.open = !compactNavigation.matches; }
  updateMenuLayout();
  compactNavigation.addEventListener("change", updateMenuLayout);
  for (const link of navigationLinks) {
    link.addEventListener("click", () => {
      if (compactNavigation.matches) {
        pageMenu.open = false;
        const section = byId(link.hash.slice(1));
        section.tabIndex = -1;
        section.focus({preventScroll: true});
      }
    });
  }
  document.addEventListener("click", (event) => {
    if (compactNavigation.matches && pageMenu.open && !pageMenu.contains(event.target)) pageMenu.open = false;
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && compactNavigation.matches && pageMenu.open) {
      pageMenu.open = false;
      pageMenu.querySelector("summary").focus();
    }
  });
  function updateNavigation() {
    const documentHeight = document.documentElement.scrollHeight;
    const atEnd = window.scrollY + window.innerHeight >= documentHeight - 3;
    let activeSection = navigationSections[0];
    for (const section of navigationSections) {
      if (section.getBoundingClientRect().top <= 120 || atEnd) activeSection = section;
    }
    const active = "#" + activeSection.id;
    for (const link of navigationLinks) {
      const selected = link.getAttribute("href") === active;
      link.classList.toggle("active", selected);
      if (selected) link.setAttribute("aria-current", "location");
      else link.removeAttribute("aria-current");
    }
  }
  updateNavigation();
  window.addEventListener("hashchange", updateNavigation);
  let navigationFrame = null;
  window.addEventListener("scroll", () => {
    if (navigationFrame !== null) return;
    navigationFrame = window.requestAnimationFrame(() => {
      navigationFrame = null;
      updateNavigation();
    });
  }, {passive: true});
  if ("IntersectionObserver" in window && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    const section = document.querySelector(".reveal-once");
    if (section) {
      const reveal = new IntersectionObserver((entries, observer) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          section.classList.add("is-revealed");
          observer.disconnect();
        }
      }, {threshold: .08});
      reveal.observe(section);
    }
  }
}

initialize();
