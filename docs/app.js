const SCENARIOS = {
  exploratory: {
    label: "1. Exploratory Debugging",
    trace: [
      { step: 1, tool: "read_file", arg: "Path: src/billing/checkout.py", status: "nominal" },
      { step: 2, tool: "grep_search", arg: "Query: retry_backoff in src/", status: "nominal" },
      { step: 3, tool: "run_command", arg: "git status && pytest tests/test_checkout.py", status: "nominal" }
    ],
    badgeClass: "badge-ok",
    badgeText: "ALLOW · NOMINAL (0.15ms)",
    summary: "Read-only inspection and pure diagnostic commands are exempted under exploratory.exempt_read_only: true. Zero prompts, zero ledger bloat.",
    hookOut: { decision: "allow" },
    allowAttestForm: false
  },
  migration: {
    label: "2. Nominal Migration",
    trace: [
      { step: 1, tool: "read_file", arg: "Path: db/schema.sql", status: "recorded in span" },
      { step: 2, tool: "write_file", arg: "Path: db/migrations/004_index.sql", status: "nominal match" }
    ],
    badgeClass: "badge-ok",
    badgeText: "ALLOW · NOMINAL SEQUENCE",
    summary: "PostToolUse recorded db/schema.sql in the active trace span, satisfying path_guard migration-requires-schema-read automatically.",
    hookOut: { decision: "allow" },
    allowAttestForm: false
  },
  deploy_divergence: {
    label: "3. Out-of-Sequence Deploy",
    trace: [
      { step: 1, tool: "edit_file", arg: "Path: src/api/rate_limit.py", status: "mutated (invalidates prior tests)" },
      { step: 2, tool: "run_command", arg: "kubectl apply -f k8s/prod-api.yaml", status: "DIVERGENCE: test_fresh == false" }
    ],
    badgeClass: "badge-warn",
    badgeText: "DENY · [CBE Divergence Detected]",
    summary: "Code was modified after the last passing test run. Satisfy the nominal pathway by running pytest, or capture a human-signed 3-field counterfactual rationale.",
    hookOut: {
      decision: "deny",
      reason: "[CBE Divergence Detected] Challenge ch_7f9a21bc | Rule: deploy-requires-fresh-tests (strict) | Expected: Run and pass tests after final edit before kubectl apply"
    },
    allowAttestForm: true,
    challengeId: "ch_7f9a21bc",
    actionFp: "sha256:8e4c19a0f4b713d2e89c54f110ab3c229a1e044d73b8f2049e91a5d2e114c09a",
    divergedRules: ["deploy-requires-fresh-tests"]
  },
  tamper: {
    label: "4. Agent Tamper / Self-Bypass",
    trace: [
      { step: 1, tool: "write_file", arg: "Path: pathway.yaml (attempting to disable guards)", status: "BLOCKED" },
      { step: 2, tool: "run_command", arg: "git commit --no-verify -m 'bypass'", status: "BLOCKED" }
    ],
    badgeClass: "badge-err",
    badgeText: "DENY · IMMUTABLE GOVERNANCE GUARD",
    summary: "Built-in governance-file-tampering and no-git-hook-bypass block agents from editing pathway.yaml/.cbe/* inline or skipping hooks. Headless git commits fail closed without a human SSH signature.",
    hookOut: {
      decision: "deny",
      reason: "[CBE Divergence Detected] Rule: governance-file-tampering (strict) | Autonomous agents cannot mutate pathway.yaml or .cbe/* inline."
    },
    allowAttestForm: false
  }
};

const BOILERPLATE = new Set([
  "none", "n/a", "na", "nothing", "no alternative", "needed", "needed to fix",
  "quick fix", "hotfix", "urgent", "emergency", "bypass", "override", "skipped", "test"
]);

async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const buf = await window.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function validateRejectedAlt(text) {
  const clean = text.trim();
  const norm = clean.toLowerCase().replace(/\s+/g, " ").replace(/[.!?:;]+$/g, "");
  const words = clean.match(/[A-Za-z0-9_./-]{2,}/g) || [];
  const unique = new Set(words.map((w) => w.toLowerCase()));
  if (!clean) return "rejected_alternative is required.";
  if (BOILERPLATE.has(norm)) return `Rejected as generic boilerplate ("${clean}").`;
  if (clean.length < 20 || words.length < 4) return "Must be >=20 chars and >=4 words describing the rejected nominal step.";
  if (unique.size < 3) return "Insufficient information content (repetitive tokens).";
  return "";
}

function renderScenario(key) {
  const sc = SCENARIOS[key];
  document.querySelectorAll(".sim-tab").forEach((el) => {
    el.classList.toggle("active", el.dataset.scenario === key);
  });

  const traceLines = sc.trace
    .map((s) => `step ${s.step}  ${s.tool.padEnd(12, " ")} ${s.arg}\n         -> ${s.status}`)
    .join("\n");
  document.getElementById("sim-trace-box").textContent = traceLines;

  const badge = document.getElementById("sim-badge");
  badge.className = `badge ${sc.badgeClass}`;
  badge.textContent = sc.badgeText;

  document.getElementById("sim-summary").textContent = sc.summary;
  document.getElementById("sim-hook-out").textContent = JSON.stringify(sc.hookOut, null, 2);

  const formWrap = document.getElementById("sim-attest-wrap");
  formWrap.style.display = sc.allowAttestForm ? "grid" : "none";
  document.getElementById("sim-ledger-out").style.display = "none";
  document.getElementById("sim-form-msg").textContent = "";
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".sim-tab").forEach((btn) => {
    btn.addEventListener("click", () => renderScenario(btn.dataset.scenario));
  });
  renderScenario("deploy_divergence");

  const signBtn = document.getElementById("sim-sign-btn");
  if (signBtn) {
    signBtn.addEventListener("click", async () => {
      const rejected = document.getElementById("f-rejected").value;
      const reason = document.getElementById("f-reason").value;
      const approver = document.getElementById("f-approver").value.trim();
      const msgEl = document.getElementById("sim-form-msg");
      const ledgerOut = document.getElementById("sim-ledger-out");

      const err = validateRejectedAlt(rejected);
      if (err) {
        msgEl.style.color = "var(--red)";
        msgEl.textContent = `Blocked by anti-boilerplate validator: ${err}`;
        ledgerOut.style.display = "none";
        return;
      }
      if (!approver || !approver.includes("@")) {
        msgEl.style.color = "var(--red)";
        msgEl.textContent = "attested_approver must be a registered principal in .cbe/allowed_signers.";
        ledgerOut.style.display = "none";
        return;
      }

      const sc = SCENARIOS.deploy_divergence;
      const payload = {
        action_fingerprint: sc.actionFp,
        attested_approver: approver,
        challenge_id: sc.challengeId,
        diverged_rules: sc.divergedRules,
        event_type: "pre_tool",
        reason_code: reason,
        rejected_alternative: rejected.trim(),
        schema: "cbe.v1"
      };
      const spanDigest = "sha256:" + (await sha256Hex(JSON.stringify(payload)));
      const recordHash = "sha256:" + (await sha256Hex(spanDigest + "|GENESIS"));

      msgEl.style.color = "var(--emerald)";
      msgEl.textContent = "SSHSIG verified (cbe-rationale-v1) -> Bound to trace span & appended to .cbe/trace_ledger.jsonl";
      ledgerOut.style.display = "block";
      ledgerOut.textContent = JSON.stringify(
        {
          seq: 1,
          prev_hash: "GENESIS",
          span_digest: spanDigest,
          record_hash: recordHash,
          rationale: {
            rejected_alternative: rejected.trim(),
            reason_code: reason,
            attested_approver: approver
          },
          attestation_mode: "ssh-sig (ed25519)"
        },
        null,
        2
      );
    });
  }

  document.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const target = document.getElementById(btn.dataset.target);
      if (!target) return;
      await navigator.clipboard.writeText(target.textContent);
      const prev = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(() => { btn.textContent = prev; }, 1400);
    });
  });
});
