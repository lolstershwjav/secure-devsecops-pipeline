"""Tiny policy gate; intentionally limited and separate from external scanners."""
import ast,json,re
from pathlib import Path

def checks(root):
    root=Path(root)
    findings=[]
    for path in sorted((root/"portal").rglob("*.py")):
        tree=ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node,ast.Call):
                name=node.func.id if isinstance(node.func,ast.Name) else node.func.attr if isinstance(node.func,ast.Attribute) else ""
                if name in ("eval","exec"):
                    findings.append(("dynamic_execution",str(path.relative_to(root)),node.lineno))
                if name in ("execute","executemany") and node.args and not isinstance(node.args[0],ast.Constant):
                    findings.append(("dynamic_sql",str(path.relative_to(root)),node.lineno))
    js=(root/"portal/static/app.js").read_text()
    if re.search(r"\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML\s*\(",js):
        findings.append(("unsafe_dom","portal/static/app.js",0))
    # Restricted high-confidence credential patterns, never prints matched values.
    patterns=[r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",r"\bAKIA[A-Z0-9]{16}\b",r"\bghp_[A-Za-z0-9]{36}\b"]
    for path in sorted((root/"portal").rglob("*")):
        if path.is_file() and path.suffix in (".py",".html",".js",".css"):
            for lineno,line in enumerate(path.read_text().splitlines(),1):
                if any(re.search(pattern,line) for pattern in patterns):findings.append(("secret_pattern",str(path.relative_to(root)),lineno))
    for lineno,line in enumerate((root/"requirements.txt").read_text().splitlines(),1):
        if line.strip() and not re.fullmatch(r"[a-zA-Z0-9_-]+==[0-9.]+",line.strip()):
            findings.append(("dependency_not_pinned","requirements.txt",lineno))
    users=re.findall(r"^USER\s+(\S+)",(root/"Dockerfile").read_text(),re.M)
    if not users or users[-1] in ("root","0","0:0"):findings.append(("root_container","Dockerfile",0))
    return sorted(findings)

def main():
    findings=checks(Path(__file__).resolve().parents[1])
    report={"status":"pass" if not findings else "fail","findings":[{"check":c,"path":p,"line":n} for c,p,n in findings],
            "scope":"Local code and configuration policy checks; not CVE, full SAST or image analysis."}
    print(json.dumps(report,indent=2))
    return int(bool(findings))
if __name__=="__main__":raise SystemExit(main())
