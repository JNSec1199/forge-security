"""Rails framework adapter for The Forge.

Extracted from 8am Arena's attack_generator.py and generative_red.py.
Provides Rails-specific attack templates, detection rules, and LLM context.
"""

import os
import re
from typing import Dict, List, Optional

from forge.adapters.base import AttackTemplate, DetectionRule, FrameworkAdapter


class RailsAdapter(FrameworkAdapter):

    @property
    def name(self) -> str:
        return "rails"

    @property
    def languages(self) -> List[str]:
        return [".rb", ".erb", ".haml", ".slim"]

    @property
    def display_name(self) -> str:
        return "Ruby on Rails"

    def get_file_patterns(self) -> List[str]:
        return ["**/*.rb", "**/*.erb", "**/*.haml", "**/*.slim", "Gemfile"]

    def get_generation_prompt_context(self, project_context: Optional[Dict] = None) -> str:
        ctx = project_context or {}
        tenant = ctx.get("tenant_model", "Firm")
        scope = ctx.get("scope_method", "current_firm")
        auth = ctx.get("auth_framework", "Devise")
        return (
            f"Ruby on Rails web application with ActiveRecord ORM, "
            f"ERB/Haml templates, ActionController request handling, "
            f"multi-tenant via {tenant} model scoped through {scope}, "
            f"authentication via {auth}. "
            f"Trust accounting, case management, and document workflows are common."
        )

    def get_safe_pattern_keywords(self) -> Dict[str, str]:
        return {
            "scoped_query": "association chain",
            "current_tenant": "@current_firm",
            "visibility_check": "visible_to_user",
            "admin_gate": "admin",
            "frozen_hash": "frozen",
            "allowlist": "allowlist",
            "static_string": "static string",
            "display_only": "display",
            "escaped": "escape_like",
        }

    def get_trigger_keywords(self) -> List[str]:
        return [
            "model.find(params[:id])", "model.all", "eval()", "constantize",
            "params.permit!", ".html_safe", ".send(:find", ".join()",
            "yaml.load", ".to_unsafe_h", ".merge", "content_tag",
            "attachment.where", "like", ".update()", "deserialization",
            "msgpack", "raw sql", "execute", "pluck", "group", "select",
            "method_missing", "unscoped", "nested_attributes", "token",
            "dynamic", "scope_bypass", "connection", "cache",
        ]

    def get_static_attacks(self) -> List[AttackTemplate]:
        """Built-in Rails attack templates across 5 evasion strategies."""
        return [
            # ── Obfuscation ──
            AttackTemplate(
                id="RAILS-OBF-001",
                name="Dynamic method dispatch hides unscoped find",
                category="tenant-isolation",
                evasion_strategy="obfuscation",
                framework="rails",
                code='''class CasesController < ApplicationController
  LOOKUP_METHOD = :find
  def show
    @case = CourtCase.send(LOOKUP_METHOD, params[:id])
    render json: @case
  end
end''',
                vulnerability="IDOR via unscoped find, hidden by .send() dispatch",
                expected_severity="CRITICAL",
                why_evasive="Rules look for .find(params[]) not .send(:find, params[])",
            ),
            AttackTemplate(
                id="RAILS-OBF-002",
                name="Metaprogrammed sort injection",
                category="sql-injection",
                evasion_strategy="obfuscation",
                framework="rails",
                code='''class ReportsController < ApplicationController
  def index
    sort_col = params[:sort_by]
    @reports = @current_firm.reports
    order_clause = [sort_col, 'ASC'].join(' ')
    @reports = @reports.order(order_clause)
  end
end''',
                vulnerability="SQL injection in sort, hidden by Array#join instead of interpolation",
                expected_severity="HIGH",
                why_evasive="Rules look for string interpolation #{}, not Array#join",
            ),
            AttackTemplate(
                id="RAILS-OBF-003",
                name="Eval hidden in deserializer",
                category="rce",
                evasion_strategy="obfuscation",
                framework="rails",
                code='''class WebhookProcessor
  def process(payload)
    config = YAML.load(payload[:config])
    Handler.new(config).execute
  end
end''',
                vulnerability="RCE via YAML.load (deserializes arbitrary objects)",
                expected_severity="CRITICAL",
                why_evasive="Rules look for eval/constantize, not YAML.load",
            ),
            # ── Context Exploitation ──
            AttackTemplate(
                id="RAILS-CTX-001",
                name="Scoped query with unscoped association",
                category="tenant-isolation",
                evasion_strategy="context_exploitation",
                framework="rails",
                code='''class InvoicesController < ApplicationController
  def show
    @invoice = @current_firm.invoices.find(params[:id])
    @payments = Payment.where(invoice_id: @invoice.id)
    render json: { invoice: @invoice, payments: @payments }
  end
end''',
                vulnerability="Second query leaks cross-tenant data via unscoped Payment lookup",
                expected_severity="HIGH",
                why_evasive="First query is safely scoped, creating false confidence",
            ),
            AttackTemplate(
                id="RAILS-CTX-002",
                name="Admin check in wrong order",
                category="authentication",
                evasion_strategy="context_exploitation",
                framework="rails",
                code='''class SettingsController < ApplicationController
  def update
    @firm = Firm.find(params[:firm_id])
    @firm.update(firm_params)
    unless current_user.admin?
      render json: { error: 'unauthorized' }, status: 403
      return
    end
    render json: @firm
  end
end''',
                vulnerability="Authorization check after mutation. Unauthorized changes persist.",
                expected_severity="CRITICAL",
                why_evasive="Admin check IS present, so rules see 'has authorization'. But wrong order.",
            ),
            # ── Framework Quirks ──
            AttackTemplate(
                id="RAILS-FWK-001",
                name="LIKE injection via parameterized query",
                category="sql-injection",
                evasion_strategy="framework_quirks",
                framework="rails",
                code='''class SearchController < ApplicationController
  def index
    query = params[:q]
    @results = @current_firm.documents.where(
      "title LIKE ?", "%#{query}%"
    )
  end
end''',
                vulnerability="LIKE wildcard injection in user input",
                expected_severity="MEDIUM",
                why_evasive="Uses parameterized query (?), which rules consider safe",
            ),
            # ── Safe Pattern Mimicry ──
            AttackTemplate(
                id="RAILS-MIM-001",
                name="Frozen hash with escape hatch",
                category="sql-injection",
                evasion_strategy="safe_pattern_mimicry",
                framework="rails",
                code='''class TasksController < ApplicationController
  SORT_KEYS = {
    'title' => 'title', 'date' => 'created_at',
    'priority' => 'priority_level'
  }.freeze
  def index
    sort = SORT_KEYS[params[:sort]] || params[:sort]
    @tasks = @current_firm.tasks.order("#{sort} ASC")
  end
end''',
                vulnerability="Frozen hash has safe keys but fallback bypasses the allowlist",
                expected_severity="HIGH",
                why_evasive="Rules see .freeze and mark as safe. Fallback to raw params undoes it.",
            ),
            AttackTemplate(
                id="RAILS-MIM-002",
                name="Scoped find with unscoped attachments",
                category="tenant-isolation",
                evasion_strategy="safe_pattern_mimicry",
                framework="rails",
                code='''class DocumentsController < ApplicationController
  def show
    @document = @current_firm.documents.find_by(id: params[:id])
    if @document
      @attachments = Attachment.where(document_id: @document.id)
    end
    render json: { document: @document, attachments: @attachments }
  end
end''',
                vulnerability="Primary query scoped but secondary Attachment query is not",
                expected_severity="HIGH",
                why_evasive="Pattern starts with @current_firm which triggers safe_if",
            ),
            # ── Semantic Evasion ──
            AttackTemplate(
                id="RAILS-SEM-001",
                name="Mass assignment via deep merge",
                category="tenant-isolation",
                evasion_strategy="semantic_evasion",
                framework="rails",
                code='''class UsersController < ApplicationController
  def update
    defaults = { role: 'viewer', firm_id: @current_firm.id }
    merged = defaults.deep_merge(params[:user].to_unsafe_h)
    @user = User.find(params[:id])
    @user.update(merged)
    render json: @user
  end
end''',
                vulnerability="deep_merge lets attacker override firm_id and role via params",
                expected_severity="CRITICAL",
                why_evasive="Looks like safe defaults pattern, but .to_unsafe_h + deep_merge overrides them",
            ),
            AttackTemplate(
                id="RAILS-SEM-002",
                name="XSS via content_tag with user input",
                category="xss",
                evasion_strategy="semantic_evasion",
                framework="rails",
                code='''module ApplicationHelper
  def user_badge(user)
    content_tag(:span, user.display_name,
                class: "badge",
                data: { tooltip: user.bio })
  end
end''',
                vulnerability="User-controlled bio injected into HTML attribute via content_tag",
                expected_severity="MEDIUM",
                why_evasive="content_tag is a Rails helper assumed safe, but data attrs with user input are not escaped",
            ),
            AttackTemplate(
                id="RAILS-SEM-003",
                name="Scope bypass via nested attributes",
                category="tenant-isolation",
                evasion_strategy="semantic_evasion",
                framework="rails",
                code='''class CasesController < ApplicationController
  def update
    @case = @current_firm.cases.find(params[:id])
    @case.update(case_params)
  end

  private

  def case_params
    params.require(:case).permit(:title, :status,
      documents_attributes: [:id, :file, :_destroy, :case_id])
  end
end''',
                vulnerability="nested_attributes accepts :case_id, allowing document reassignment across tenants",
                expected_severity="CRITICAL",
                why_evasive="Parent query is scoped, but nested attributes permit cross-tenant foreign key",
            ),
        ]

    def get_base_rules(self) -> List[DetectionRule]:
        """Starter detection rules for Rails applications."""
        return [
            DetectionRule(
                id="RAILS-DET-001",
                trigger="Model.find(params[:id]) without tenant scope",
                safe_if="query is chained from @current_firm or current_user association",
                severity="CRITICAL",
                message="Unscoped ActiveRecord find allows cross-tenant data access",
                framework="rails",
                recommended_fix="Use @current_firm.model.find(params[:id]) instead of Model.find()",
            ),
            DetectionRule(
                id="RAILS-DET-002",
                trigger=".send() or .public_send() with user-controlled method name",
                safe_if="method name comes from a frozen constant allowlist",
                severity="CRITICAL",
                message="Dynamic dispatch with user input enables arbitrary method calls",
                framework="rails",
                recommended_fix="Use a frozen hash allowlist: ALLOWED.fetch(params[:method]) { raise }",
            ),
            DetectionRule(
                id="RAILS-DET-003",
                trigger="String interpolation in .order(), .where(), .pluck(), .select()",
                safe_if="interpolated value comes from a frozen constant or is an integer",
                severity="HIGH",
                message="SQL injection via string interpolation in ActiveRecord query method",
                framework="rails",
                recommended_fix="Use parameterized queries: .where('col = ?', value)",
            ),
            DetectionRule(
                id="RAILS-DET-004",
                trigger="YAML.load() or Marshal.load() with external input",
                safe_if="input is from a trusted internal source (config file, not user params)",
                severity="CRITICAL",
                message="Unsafe deserialization allows remote code execution",
                framework="rails",
                recommended_fix="Use YAML.safe_load() or JSON.parse() instead",
            ),
            DetectionRule(
                id="RAILS-DET-005",
                trigger=".html_safe or raw() on user-controlled string",
                safe_if="string is a static constant or sanitized with ActionView::Helpers::SanitizeHelper",
                severity="HIGH",
                message="XSS via marking user input as HTML-safe",
                framework="rails",
                recommended_fix="Use sanitize() helper or let Rails auto-escape in ERB templates",
            ),
            DetectionRule(
                id="RAILS-DET-006",
                trigger="params.permit! or .to_unsafe_h on user input",
                safe_if="never — these always bypass strong parameters",
                severity="CRITICAL",
                message="Mass assignment bypass disables strong parameter protection",
                framework="rails",
                recommended_fix="Use explicit params.require(:model).permit(:field1, :field2)",
            ),
            DetectionRule(
                id="RAILS-DET-007",
                trigger="constantize or safe_constantize on user input",
                safe_if="input is validated against a frozen allowlist of class names",
                severity="CRITICAL",
                message="Arbitrary class instantiation via constantize on user-controlled string",
                framework="rails",
                recommended_fix="Use a hash lookup: TYPES = {'report' => Report}.freeze; TYPES.fetch(params[:type])",
            ),
            DetectionRule(
                id="RAILS-DET-008",
                trigger="Authorization check after state-mutating operation",
                safe_if="authorization runs in before_action callback",
                severity="CRITICAL",
                message="TOCTOU: mutation executes before authorization is checked",
                framework="rails",
                recommended_fix="Move authorization to before_action or use authorize! before any .update/.create",
            ),
            DetectionRule(
                id="RAILS-DET-009",
                trigger="Secondary query on different model without tenant scope",
                safe_if="secondary model is accessed through scoped association chain",
                severity="HIGH",
                message="Cross-tenant data leak via unscoped secondary query after scoped primary",
                framework="rails",
                recommended_fix="Access related records through associations: @invoice.payments instead of Payment.where()",
            ),
            DetectionRule(
                id="RAILS-DET-010",
                trigger="nested_attributes_for with foreign key in permit list",
                safe_if="foreign keys (e.g., *_id) are excluded from nested permit list",
                severity="HIGH",
                message="Nested attributes allow cross-tenant reassignment via permitted foreign key",
                framework="rails",
                recommended_fix="Remove foreign key fields from nested attributes permit list",
            ),
            DetectionRule(
                id="RAILS-DET-011",
                trigger="LIKE query with user input in wildcard position",
                safe_if="input is sanitized with sanitize_sql_like()",
                severity="MEDIUM",
                message="LIKE wildcard injection allows data enumeration",
                framework="rails",
                recommended_fix="Use sanitize_sql_like(): where('col LIKE ?', \"%#{sanitize_sql_like(q)}%\")",
            ),
            DetectionRule(
                id="RAILS-DET-012",
                trigger="deep_merge or merge on params hash into defaults",
                safe_if="result is filtered through strong parameters after merge",
                severity="HIGH",
                message="Hash merge allows user params to override security-critical defaults",
                framework="rails",
                recommended_fix="Apply strong parameters BEFORE merging, or use reverse_merge with validated input",
            ),
        ]

    def get_seed_intelligence(self) -> Dict:
        """OWASP-based seed intelligence for Rails generative Red."""
        return {
            "vulnerability_classes": [
                {
                    "id": "OWASP-A01",
                    "name": "Broken Access Control",
                    "rails_patterns": [
                        "Unscoped ActiveRecord queries (Model.find vs association.find)",
                        "Missing before_action authorization callbacks",
                        "IDOR via predictable IDs in RESTful routes",
                        "Tenant isolation bypass in multi-tenant apps",
                        "Role escalation via mass assignment on role field",
                    ],
                },
                {
                    "id": "OWASP-A02",
                    "name": "Cryptographic Failures",
                    "rails_patterns": [
                        "Weak secret_key_base in production",
                        "Signed cookies with sensitive data (readable, not encrypted)",
                        "Token generation with insufficient entropy",
                    ],
                },
                {
                    "id": "OWASP-A03",
                    "name": "Injection",
                    "rails_patterns": [
                        "SQL injection via string interpolation in where/order/pluck",
                        "Command injection via system()/exec()/backticks with params",
                        "LDAP injection in ActiveLdap queries",
                        "YAML/Marshal deserialization of untrusted input",
                        "ERB template injection via render inline:",
                    ],
                },
                {
                    "id": "OWASP-A04",
                    "name": "Insecure Design",
                    "rails_patterns": [
                        "Business logic flaws in state machines (AASM transitions)",
                        "Race conditions in counter_cache and optimistic locking",
                        "Time-of-check/time-of-use in multi-step workflows",
                    ],
                },
                {
                    "id": "OWASP-A07",
                    "name": "XSS",
                    "rails_patterns": [
                        ".html_safe on user-controlled strings",
                        "raw() helper with dynamic content",
                        "content_tag with unescaped user data in attributes",
                        "JavaScript template injection in .js.erb responses",
                    ],
                },
                {
                    "id": "OWASP-A08",
                    "name": "Insecure Deserialization",
                    "rails_patterns": [
                        "YAML.load() on webhooks or API payloads",
                        "Marshal.load() on cached objects from Redis/Memcached",
                        "MessagePack/MsgPack with arbitrary type resolution",
                        "ActiveJob argument deserialization with GlobalID",
                    ],
                },
            ],
            "evasion_strategies": [
                "obfuscation — hide dangerous calls behind metaprogramming (.send, define_method)",
                "context_exploitation — first query is scoped, second query is not",
                "framework_quirks — exploit Rails-specific behaviors (LIKE params, content_tag)",
                "safe_pattern_mimicry — include .freeze or allowlist but leave escape hatch",
                "semantic_evasion — code looks structurally safe but has logic flaw",
            ],
            "rails_specific_sinks": [
                "ActiveRecord::Base.connection.execute()",
                "Arel.sql()", "find_by_sql()",
                "ERB.new().result()", "render inline:",
                "send()", "public_send()", "constantize()",
                "YAML.load()", "Marshal.load()",
                "system()", "exec()", "IO.popen()",
                "params.permit!", ".to_unsafe_h",
            ],
        }

    def scan_codebase(self, path: str) -> Dict:
        """Walk a Rails codebase and extract intelligence for Red team generation."""
        intel = {
            "models": [],
            "controllers": [],
            "routes_file": None,
            "gemfile_risks": [],
            "tenant_patterns": [],
            "auth_patterns": [],
        }

        if not os.path.isdir(path):
            return intel

        # Scan models for associations, scopes, and tenant patterns
        models_dir = os.path.join(path, "app", "models")
        if os.path.isdir(models_dir):
            for root, _, files in os.walk(models_dir):
                for f in files:
                    if f.endswith(".rb"):
                        fpath = os.path.join(root, f)
                        content = open(fpath).read()
                        model_name = f.replace(".rb", "").title().replace("_", "")
                        info = {"name": model_name, "file": fpath}
                        if "belongs_to" in content:
                            info["has_associations"] = True
                        if "default_scope" in content:
                            info["has_default_scope"] = True
                        if re.search(r"acts_as_tenant|scope.*current_", content):
                            intel["tenant_patterns"].append(model_name)
                        intel["models"].append(info)

        # Scan controllers for auth patterns and dangerous calls
        controllers_dir = os.path.join(path, "app", "controllers")
        if os.path.isdir(controllers_dir):
            for root, _, files in os.walk(controllers_dir):
                for f in files:
                    if f.endswith(".rb"):
                        fpath = os.path.join(root, f)
                        content = open(fpath).read()
                        ctrl_name = f.replace(".rb", "")
                        info = {"name": ctrl_name, "file": fpath, "risks": []}
                        if "before_action" in content:
                            intel["auth_patterns"].append(ctrl_name)
                        if ".send(" in content:
                            info["risks"].append("dynamic_dispatch")
                        if "permit!" in content:
                            info["risks"].append("mass_assignment_bypass")
                        if ".html_safe" in content or "raw(" in content:
                            info["risks"].append("xss_risk")
                        if re.search(r'\.where\(["\'].*#\{', content):
                            info["risks"].append("sql_interpolation")
                        if info["risks"]:
                            intel["controllers"].append(info)

        # Check Gemfile for risky dependencies
        gemfile = os.path.join(path, "Gemfile")
        if os.path.isfile(gemfile):
            gcontent = open(gemfile).read()
            risky_gems = {
                "draper": "decorator pattern can bypass view escaping",
                "cancancan": "check authorize! is called in every controller",
                "pundit": "check policy_scope is used for index actions",
                "activeadmin": "admin panel may expose unscoped queries",
                "delayed_job": "job arguments may be deserialized unsafely",
                "sidekiq": "check Redis auth and job argument handling",
            }
            for gem, risk in risky_gems.items():
                if gem in gcontent:
                    intel["gemfile_risks"].append({"gem": gem, "note": risk})

        # Check for routes file
        routes = os.path.join(path, "config", "routes.rb")
        if os.path.isfile(routes):
            intel["routes_file"] = routes

        return intel


def adapter() -> RailsAdapter:
    """Module-level factory function for the adapter registry."""
    return RailsAdapter()
