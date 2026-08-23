"""Tests for Layer 3: Code Patterns."""

from pathlib import Path

from aegis.core.scanner import get_available_layers, scan
from aegis.layers.patterns import PatternsLayer
from aegis.models import Severity


class TestPatternsLayer:
    def setup_method(self):
        self.layer = PatternsLayer()

    def test_layer_name(self):
        assert self.layer.name == "code-patterns"

    # --- SQL injection ---

    def test_detect_sql_fstring(self, tmp_path: Path):
        f = tmp_path / "db.py"
        f.write_text('cursor.execute(f"SELECT * FROM users WHERE id={uid}")\n')
        findings = self.layer.scan(f)
        assert any("f-string" in x.title for x in findings)
        assert all(x.severity == Severity.HIGH for x in findings)

    def test_detect_sql_format(self, tmp_path: Path):
        f = tmp_path / "db.py"
        f.write_text(
            'query = "SELECT * FROM users WHERE name=\'{}\'".format(name)\n'
        )
        findings = self.layer.scan(f)
        assert any("format()" in x.title for x in findings)

    def test_detect_sql_concat(self, tmp_path: Path):
        f = tmp_path / "db.py"
        f.write_text('sql = "SELECT * FROM users WHERE id=" + user_id\n')
        findings = self.layer.scan(f)
        assert any("Concatenation" in x.title for x in findings)

    def test_detect_sql_percent(self, tmp_path: Path):
        f = tmp_path / "db.py"
        f.write_text("sql = \"DELETE FROM users WHERE id='%s'\" % uid\n")
        findings = self.layer.scan(f)
        assert any("% Formatting" in x.title for x in findings)

    def test_detect_js_template_literal_sql(self, tmp_path: Path):
        f = tmp_path / "query.js"
        f.write_text("const q = `SELECT * FROM users WHERE id=${uid}`;\n")
        findings = self.layer.scan(f)
        assert any("Template Literal" in x.title for x in findings)

    def test_safe_parameterized_query_not_flagged(self, tmp_path: Path):
        f = tmp_path / "db.py"
        f.write_text('cursor.execute("SELECT * FROM users WHERE id=?", (uid,))\n')
        findings = self.layer.scan(f)
        assert len(findings) == 0

    def test_plain_sql_string_not_flagged(self, tmp_path: Path):
        f = tmp_path / "db.py"
        f.write_text('SQL = "SELECT id, name FROM users ORDER BY created_at"\n')
        findings = self.layer.scan(f)
        assert len(findings) == 0

    # --- XSS ---

    def test_detect_dangerously_set_inner_html(self, tmp_path: Path):
        f = tmp_path / "App.jsx"
        f.write_text('<div dangerouslySetInnerHTML={{ __html: html }} />\n')
        findings = self.layer.scan(f)
        assert any("dangerouslySetInnerHTML" in x.title for x in findings)

    def test_detect_inner_html_assignment(self, tmp_path: Path):
        f = tmp_path / "app.js"
        f.write_text("el.innerHTML = userInput;\n")
        findings = self.layer.scan(f)
        assert any("innerHTML" in x.title for x in findings)

    def test_detect_document_write(self, tmp_path: Path):
        f = tmp_path / "app.js"
        f.write_text("document.write(location.hash);\n")
        findings = self.layer.scan(f)
        assert any("document.write" in x.title for x in findings)

    def test_detect_vue_v_html(self, tmp_path: Path):
        f = tmp_path / "comp.vue"
        f.write_text("<div v-html='rawHtml'></div>\n")
        findings = self.layer.scan(f)
        assert any("v-html" in x.title for x in findings)

    def test_detect_render_template_string_variable(self, tmp_path: Path):
        f = tmp_path / "views.py"
        f.write_text("return render_template_string(user_template)\n")
        findings = self.layer.scan(f)
        assert any("render_template_string" in x.title for x in findings)

    def test_xss_severity_is_medium(self, tmp_path: Path):
        f = tmp_path / "app.js"
        f.write_text("el.innerHTML = data;\n")
        findings = self.layer.scan(f)
        assert len(findings) >= 1
        assert findings[0].severity == Severity.MEDIUM

    # --- Insecure deserialization ---

    def test_detect_pickle_loads(self, tmp_path: Path):
        f = tmp_path / "worker.py"
        f.write_text("data = pickle.loads(payload)\n")
        findings = self.layer.scan(f)
        assert any("Pickle" in x.title for x in findings)

    def test_unsafe_yaml_load_flagged(self, tmp_path: Path):
        f = tmp_path / "conf.py"
        f.write_text("cfg = yaml.load(stream)\n")
        findings = self.layer.scan(f)
        assert any("YAML" in x.title for x in findings)

    def test_safe_yaml_load_not_flagged(self, tmp_path: Path):
        f = tmp_path / "conf.py"
        f.write_text("cfg = yaml.safe_load(stream)\n")
        findings = self.layer.scan(f)
        assert len(findings) == 0

    def test_yaml_load_with_safeloader_not_flagged(self, tmp_path: Path):
        f = tmp_path / "conf.py"
        f.write_text("cfg = yaml.load(stream, Loader=yaml.SafeLoader)\n")
        findings = self.layer.scan(f)
        assert len(findings) == 0

    def test_detect_marshal(self, tmp_path: Path):
        f = tmp_path / "x.py"
        f.write_text("obj = marshal.loads(blob)\n")
        findings = self.layer.scan(f)
        assert any("marshal" in x.title.lower() for x in findings)

    def test_detect_php_unserialize(self, tmp_path: Path):
        f = tmp_path / "api.php"
        f.write_text("$obj = unserialize($_COOKIE['session']);\n")
        findings = self.layer.scan(f)
        assert any("unserialize" in x.title for x in findings)

    def test_detect_java_objectinputstream(self, tmp_path: Path):
        f = tmp_path / "Svc.java"
        f.write_text(
            "ObjectInputStream ois = new ObjectInputStream(inputStream);\n"
        )
        findings = self.layer.scan(f)
        assert any("ObjectInputStream" in x.title for x in findings)

    # --- Dynamic code execution ---

    def test_detect_eval(self, tmp_path: Path):
        f = tmp_path / "calc.py"
        f.write_text("result = eval(expression)\n")
        findings = self.layer.scan(f)
        assert any(x.title == "eval() Usage" for x in findings)

    def test_literal_eval_not_flagged(self, tmp_path: Path):
        f = tmp_path / "calc.py"
        f.write_text("result = ast.literal_eval(text)\n")
        findings = self.layer.scan(f)
        assert len(findings) == 0

    def test_method_call_eval_not_flagged(self, tmp_path: Path):
        f = tmp_path / "train.py"
        f.write_text("loss = model.eval()\n")
        findings = self.layer.scan(f)
        assert len(findings) == 0

    def test_detect_exec(self, tmp_path: Path):
        f = tmp_path / "dyn.py"
        f.write_text("exec(code_string)\n")
        findings = self.layer.scan(f)
        assert any(x.title == "exec() Usage" for x in findings)

    # --- Command injection ---

    def test_detect_os_system(self, tmp_path: Path):
        f = tmp_path / "tool.py"
        f.write_text("os.system('ls ' + folder)\n")
        findings = self.layer.scan(f)
        assert any("os.system" in x.title for x in findings)

    def test_detect_os_popen(self, tmp_path: Path):
        f = tmp_path / "tool.py"
        f.write_text("out = os.popen(cmd).read()\n")
        findings = self.layer.scan(f)
        assert any("os.popen" in x.title for x in findings)

    def test_detect_subprocess_shell_true(self, tmp_path: Path):
        f = tmp_path / "tool.py"
        f.write_text(
            'subprocess.run(cmd, shell=True, capture_output=True)\n'
        )
        findings = self.layer.scan(f)
        assert any("shell=True" in x.title for x in findings)

    def test_subprocess_without_shell_not_flagged(self, tmp_path: Path):
        f = tmp_path / "tool.py"
        f.write_text("subprocess.run(['ls', folder], check=True)\n")
        findings = self.layer.scan(f)
        assert len(findings) == 0

    # --- File handling behavior ---

    def test_non_code_extension_skipped(self, tmp_path: Path):
        f = tmp_path / "notes.md"
        f.write_text("you should never call eval(x)\n")
        findings = self.layer.scan(f)
        assert len(findings) == 0

    def test_scan_directory_only_code_files(self, tmp_path: Path):
        (tmp_path / "bad.py").write_text("eval(x)\n")
        (tmp_path / "readme.md").write_text("eval(x)\n")
        findings = self.layer.scan(tmp_path)
        assert len(findings) >= 1
        assert all(f.file_path.endswith(".py") for f in findings)

    def test_excluded_dirs_skipped(self, tmp_path: Path):
        vendor = tmp_path / "node_modules"
        vendor.mkdir()
        (vendor / "lib.js").write_text("el.innerHTML = x;\n")
        (tmp_path / "app.js").write_text("var y = 1;\n")
        findings = self.layer.scan(tmp_path)
        assert len(findings) == 0

    def test_clean_code_no_findings(self, tmp_path: Path):
        f = tmp_path / "clean.py"
        f.write_text(
            'def add(a, b):\n'
            '    return a + b\n'
            '\n'
            'print(add(1, 2))\n'
        )
        findings = self.layer.scan(f)
        assert len(findings) == 0

    def test_finding_metadata_complete(self, tmp_path: Path):
        f = tmp_path / "db.py"
        f.write_text('sql = "SELECT * FROM t WHERE id=" + uid\n')
        findings = self.layer.scan(f)
        assert len(findings) >= 1
        first = findings[0]
        assert first.layer == "code-patterns"
        assert first.file_path is not None
        assert first.line_number == 1
        assert first.evidence is not None
        assert first.recommendation != ""

    def test_line_numbers_are_correct(self, tmp_path: Path):
        f = tmp_path / "multi.py"
        f.write_text("a = 1\nb = 2\nc = eval(expr)\n")
        findings = self.layer.scan(f)
        assert len(findings) >= 1
        assert findings[0].line_number == 3

    def test_max_file_size_respected(self, tmp_path: Path):
        big = tmp_path / "big.py"
        big.write_text("# " + ("x" * 100_000) + "\neval(x)\n")
        layer = PatternsLayer(config={"scan": {"max_file_size": 1024}})
        findings = layer.scan(big)
        assert len(findings) == 0


class TestRegistryIntegration:
    """Layer 3 must be wired into the scanner registry."""

    def test_registered_in_available_layers(self):
        assert "code-patterns" in get_available_layers()

    def test_scan_runs_patterns_by_default(self, tmp_path: Path):
        (tmp_path / "vuln.py").write_text('sql = "SELECT * FROM t WHERE i=" + u\n')
        result = scan(tmp_path)
        assert "code-patterns" in result.layers_run
        assert any(f.layer == "code-patterns" for f in result.findings)

    def test_config_can_disable_layer(self, tmp_path: Path):
        (tmp_path / "vuln.py").write_text("eval(x)\n")
        config = {"layers": {"code-patterns": {"enabled": False}}}
        result = scan(tmp_path, config=config)
        assert "code-patterns" not in result.layers_run

    def test_single_layer_selection(self, tmp_path: Path):
        (tmp_path / "vuln.py").write_text("eval(x)\n")
        result = scan(tmp_path, layers=["code-patterns"])
        assert result.layers_run == ["code-patterns"]
