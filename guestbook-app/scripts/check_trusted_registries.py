#!/usr/bin/env python3
"""Enforce GitLab CI & Dockerfile supply-chain compliance rules (stdlib-only).

Provides the 2nd independent `.gitlab-ci.yml` compliance opinion alongside Checkov (`gitlab_ci`),
replacing `glsec` and legacy `gitlab-compliance` while emitting JUnit XML + SARIF 2.1.0:
  - TRUSTED-REG-001 (error): Image comes from an untrusted or undocumented container registry
  - TRUSTED-REG-002 (warning): Image uses a documented fallback in compliance/trusted-registries.yaml
  - CI-PIN-001 (error): CI job/service container image is not pinned by an immutable @sha256 digest
  - CI-ISOLATE-001 (error): Static scan job using an external fallback image lacks `inherit: variables: false`
  - CI-SCRIPT-001 (error): CI script pipes remote `curl`/`wget` output into a shell/interpreter
  - CI-SCRIPT-002 (error): CI script runs `pip install` without `--require-hashes` (or local `--no-deps -e .`)
"""

from __future__ import annotations

import json
import os
import re
import sys
import xml.etree.ElementTree as ET  # nosec B405 # serializes outgoing JUnit XML only; never parses XML
from dataclasses import dataclass, field
from pathlib import Path

DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
PIPE_TO_SHELL_RE = re.compile(
    r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|ash|dash|zsh|ksh|python[23]?)\b"
)
PIP_INSTALL_RE = re.compile(r"\bpip3?\s+install\b")
UV_CMD_RE = re.compile(r"\buv\s+(?:sync|run|export|lock)\b")
STATIC_STAGES = {"lint", "security", "test", "ci-compliance"}
RESERVED_TOP_KEYS = {"stages", "variables", "default", "workflow", "include"}

SARIF_RULES = [
    {
        "id": "TRUSTED-REG-001",
        "name": "UntrustedContainerRegistry",
        "shortDescription": {
            "text": "Container image does not originate from a trusted hardened registry (dhi.io or cgr.dev)."
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "TRUSTED-REG-002",
        "name": "ApprovedFallbackContainerRegistry",
        "shortDescription": {
            "text": "Container image uses an approved fallback registry pending a free dhi.io or cgr.dev equivalent."
        },
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "CI-PIN-001",
        "name": "UnpinnedCiContainerImage",
        "shortDescription": {
            "text": "GitLab CI job or service image must be pinned by an immutable @sha256 digest."
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "CI-ISOLATE-001",
        "name": "FallbackScannerMissingVariableIsolation",
        "shortDescription": {
            "text": "Static CI job running a fallback registry image must set `inherit: variables: false`."
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "CI-SCRIPT-001",
        "name": "RemotePipeToShellExecution",
        "shortDescription": {
            "text": "GitLab CI script must not pipe remote curl/wget downloads directly into a shell or interpreter."
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "CI-SCRIPT-002",
        "name": "UnhashedPipInstallInCi",
        "shortDescription": {
            "text": "GitLab CI `pip install` commands must enforce `--require-hashes` (or local `--no-deps -e .`)."
        },
        "defaultConfiguration": {"level": "error"},
    },
]


@dataclass
class ImageRef:
    source_file: str
    line: int
    context: str
    image: str
    is_ci_job: bool = False
    job_name: str = ""


@dataclass
class CiBlock:
    name: str
    line: int
    anchor: str | None = None
    stage: str = ""
    merged_anchors: list[str] = field(default_factory=list)
    inherit_variables_false: bool = False
    images: list[ImageRef] = field(default_factory=list)
    script_lines: list[tuple[int, str]] = field(default_factory=list)


def load_policy(policy_path: Path) -> tuple[list[str], dict[str, str]]:
    trusted: list[str] = []
    fallbacks: dict[str, str] = {}
    section: str | None = None

    for raw in policy_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line == "trusted_registries:":
            section = "trusted"
            continue
        if line == "approved_fallbacks:":
            section = "fallbacks"
            continue
        if section == "trusted" and line.startswith("- "):
            trusted.append(line[2:].strip().strip("\"'"))
        elif section == "fallbacks" and ":" in line:
            key, val = line.split(":", 1)
            fallbacks[key.strip().strip("\"'")] = val.strip().strip("\"'")

    return trusted, fallbacks


def parse_gitlab_ci(ci_path: Path) -> tuple[list[CiBlock], dict[str, CiBlock]]:
    blocks: list[CiBlock] = []
    anchors: dict[str, CiBlock] = {}
    if not ci_path.exists():
        return blocks, anchors

    current: CiBlock | None = None
    subsection: str | None = None
    lines = ci_path.read_text(encoding="utf-8").splitlines()

    for lineno, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if not raw.startswith(" ") and not raw.startswith("\t"):
            subsection = None
            top_match = re.match(r"^([A-Za-z0-9_.:-]+):\s*(?:&([A-Za-z0-9_-]+))?\s*$", stripped)
            if top_match:
                key, anchor = top_match.group(1), top_match.group(2)
                if key in RESERVED_TOP_KEYS:
                    current = None
                else:
                    current = CiBlock(name=key, line=lineno, anchor=anchor)
                    blocks.append(current)
                    if anchor:
                        anchors[anchor] = current
            else:
                current = None
            continue

        if current is None:
            continue

        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 2:
            subsection = None
            stage_m = re.match(r"^\s{2}stage:\s*(\S+)", raw)
            if stage_m:
                current.stage = stage_m.group(1).strip("\"'")
                continue

            merge_m = re.match(r"^\s{2}<<:\s*(.+)$", raw)
            if merge_m:
                current.merged_anchors.extend(re.findall(r"\*([A-Za-z0-9_-]+)", merge_m.group(1)))
                continue

            if re.match(r"^\s{2}inherit:\s*\{\s*variables:\s*false\s*\}", raw):
                current.inherit_variables_false = True
                continue
            if re.match(r"^\s{2}inherit:\s*$", raw):
                subsection = "inherit"
                continue

            img_m = re.match(r"^\s{2}image:\s*(.*)$", raw)
            if img_m:
                val = img_m.group(1).strip().strip("\"'")
                if val:
                    current.images.append(
                        ImageRef(ci_path.name, lineno, f"job:{current.name}", val, True, current.name)
                    )
                else:
                    subsection = "image"
                continue

            if re.match(r"^\s{2}services:\s*$", raw):
                subsection = "services"
                continue

            if re.match(r"^\s{2}(?:before_script|script|after_script):\s*$", raw):
                subsection = "script"
                continue
            continue

        if indent >= 4:
            if subsection == "inherit":
                if re.match(r"^\s{4}variables:\s*false\b", raw):
                    current.inherit_variables_false = True
            elif subsection == "image":
                name_m = re.match(r"^\s{4}name:\s*(.+)$", raw)
                if name_m:
                    val = name_m.group(1).strip().strip("\"'")
                    current.images.append(
                        ImageRef(ci_path.name, lineno, f"job:{current.name}", val, True, current.name)
                    )
            elif subsection == "services":
                svc_inline = re.match(r"^\s{4}-\s*(?:name:\s*)?(\S.+)$", raw)
                svc_nested = re.match(r"^\s{6}name:\s*(.+)$", raw)
                if svc_inline and not svc_inline.group(1).strip().endswith(":"):
                    val = svc_inline.group(1).strip().strip("\"'")
                    current.images.append(
                        ImageRef(ci_path.name, lineno, f"service:{current.name}", val, True, current.name)
                    )
                elif svc_nested:
                    val = svc_nested.group(1).strip().strip("\"'")
                    current.images.append(
                        ImageRef(ci_path.name, lineno, f"service:{current.name}", val, True, current.name)
                    )
            elif subsection == "script":
                current.script_lines.append((lineno, stripped))

    return blocks, anchors


def extract_ci_variables(ci_path: Path) -> dict[str, str]:
    """Parse simple top-level `variables:` key/value defaults from `.gitlab-ci.yml`."""
    defaults: dict[str, str] = {}
    if not ci_path.exists():
        return defaults
    in_vars = False
    for raw in ci_path.read_text(encoding="utf-8").splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw.startswith(" ") and not raw.startswith("\t"):
            in_vars = stripped == "variables:"
            continue
        if in_vars:
            m = re.match(r"^\s{2}([A-Za-z_][A-Za-z0-9_]*):\s*(.*)$", raw)
            if m:
                defaults[m.group(1)] = m.group(2).strip().strip("\"'")
    return defaults


def expand_vars(value: str, env_vars: dict[str, str], max_depth: int = 3) -> str:
    def _repl(match: re.Match[str]) -> str:
        key = match.group(1) or match.group(2)
        return env_vars.get(key, match.group(0))

    out = value
    for _ in range(max_depth):
        nxt = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", _repl, out)
        if nxt == out:
            break
        out = nxt
    return out


def load_network_profile_vars(root: Path, profile: str) -> dict[str, str]:
    """Load `ci/profiles/public.yml` base variables, overlaid with `ci/profiles/<profile>.yml`."""
    merged: dict[str, str] = {}
    profiles_dir = root / "ci" / "profiles"
    base_file = profiles_dir / "public.yml"
    if base_file.exists():
        merged.update(extract_ci_variables(base_file))
    safe_profile = re.sub(r"[^A-Za-z0-9_-]", "", profile.strip().lower())
    if safe_profile and safe_profile != "public":
        overlay = profiles_dir / f"{safe_profile}.yml"
        if overlay.exists():
            merged.update(extract_ci_variables(overlay))
    return merged


def scan_dockerfiles(root: Path, env_vars: dict[str, str] | None = None) -> list[ImageRef]:
    refs: list[ImageRef] = []
    candidates = sorted(
        p
        for p in root.rglob("*")
        if p.is_file()
        and ".git" not in p.parts
        and (
            p.name.lower() == "dockerfile"
            or p.name.lower().startswith("dockerfile.")
            or p.name.lower().endswith(".dockerfile")
        )
    )
    for df_path in candidates:
        rel = df_path.relative_to(root).as_posix()
        stages: set[str] = set()
        df_args: dict[str, str] = {}
        for lineno, raw in enumerate(df_path.read_text(encoding="utf-8").splitlines(), start=1):
            arg_m = re.match(r"^\s*ARG\s+([A-Za-z_][A-Za-z0-9_]*)=(.+)$", raw, re.IGNORECASE)
            if arg_m:
                df_args[arg_m.group(1)] = arg_m.group(2).strip().strip("\"'")
                continue
            match = re.match(
                r"^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+([A-Za-z0-9_.-]+))?",
                raw,
                re.IGNORECASE,
            )
            if not match:
                continue
            img, alias = match.group(1), match.group(2)
            effective_vars = {**df_args, **(env_vars or {})}
            resolved_img = expand_vars(img, effective_vars)
            if resolved_img.lower() != "scratch" and resolved_img.lower() not in stages:
                refs.append(ImageRef(rel, lineno, f"{rel}:FROM", resolved_img, is_ci_job=False))
            if alias:
                stages.add(alias.lower())
    return refs


def coalesce_continuations(script_lines: list[tuple[int, str]]) -> list[tuple[int, str]]:
    merged: list[tuple[int, str]] = []
    acc_line: int | None = None
    acc_parts: list[str] = []

    for lineno, text in script_lines:
        clean = text[2:].strip() if text.startswith("- ") else text
        if clean in ("|", ">", "|-", ">-"):
            continue
        if acc_line is None:
            acc_line = lineno
        if clean.endswith("\\"):
            acc_parts.append(clean[:-1].strip())
        else:
            acc_parts.append(clean)
            merged.append((acc_line, " ".join(acc_parts)))
            acc_line = None
            acc_parts = []

    if acc_line is not None and acc_parts:
        merged.append((acc_line, " ".join(acc_parts)))
    return merged


def run_compliance_check(
    root: Path,
    junit_out: Path,
    sarif_out: Path,
    env_overrides: dict[str, str] | None = None,
) -> int:
    policy_path = root / "compliance" / "trusted-registries.yaml"
    ci_path = root / ".gitlab-ci.yml"
    trusted, fallbacks = load_policy(policy_path)

    active_profile = (
        (env_overrides or {}).get("NETWORK_PROFILE")
        or os.environ.get("NETWORK_PROFILE")
        or "public"
    )
    profile_defaults = load_network_profile_vars(root, active_profile)
    ci_defaults = extract_ci_variables(ci_path)
    env_prefixes = ("NETWORK_PROFILE", "ARTIFACTORY_HOST", "OCI_REGISTRY", "APPROVED_INTERNAL_REGISTRY")
    runtime_env = {
        **profile_defaults,
        **ci_defaults,
        **{k: v for k, v in os.environ.items() if k.startswith(env_prefixes)},
    }
    if env_overrides:
        runtime_env.update(env_overrides)
    runtime_env = {k: expand_vars(v, runtime_env) for k, v in runtime_env.items()}

    # Strict Air-Gapped / Single Internal Registry Mode:
    # When APPROVED_INTERNAL_REGISTRY is set (e.g. via NETWORK_PROFILE=airgapped or hybrid),
    # ALL public registries (cgr.dev, dhi.io, docker.io) and fallbacks are rejected.
    approved_internal = runtime_env.get("APPROVED_INTERNAL_REGISTRY", "").strip().rstrip("/")
    if approved_internal:
        trusted = [f"{approved_internal}/"]
        fallbacks = {}

    blocks, anchors = parse_gitlab_ci(ci_path)
    real_jobs = [b for b in blocks if not b.name.startswith(".")]

    for job in real_jobs:
        for ref in job.images:
            ref.image = expand_vars(ref.image, runtime_env)

    ci_refs = [ref for job in real_jobs for ref in job.images]
    df_refs = scan_dockerfiles(root, env_vars=runtime_env)
    all_refs = ci_refs + df_refs

    testsuite = ET.Element("testsuite", name="ci-pipeline-and-registry-compliance")
    sarif_results: list[dict] = []

    failures = 0
    skipped = 0

    def add_failure(tc: ET.Element, rule_id: str, fail_type: str, msg: str, uri: str, line: int) -> None:
        nonlocal failures
        failures += 1
        fail_el = ET.SubElement(tc, "failure", type=fail_type, message=msg)
        fail_el.text = msg
        sarif_results.append(
            {
                "ruleId": rule_id,
                "level": "error",
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": line},
                        }
                    }
                ],
            }
        )

    # 1. Registry trust & fallback check + CI @sha256 digest pinning check
    hardened_count = 0
    fallback_count = 0
    untrusted_count = 0

    for ref in all_refs:
        repo_only = ref.image.split("@", 1)[0].split(":", 1)[0]
        tc = ET.SubElement(
            testsuite,
            "testcase",
            classname=ref.source_file,
            name=f"[TRUSTED-REG] {ref.context} -> {ref.image}",
        )

        is_trusted = any(ref.image.startswith(prefix) for prefix in trusted)
        if is_trusted:
            hardened_count += 1
        else:
            fallback_reason = next(
                (
                    reason
                    for prefix, reason in fallbacks.items()
                    if repo_only == prefix or ref.image.startswith(prefix + ":")
                ),
                None,
            )
            if fallback_reason is not None:
                fallback_count += 1
                skipped += 1
                msg = (
                    f"Advisory: '{ref.image}' in {ref.context} uses a fallback registry instead of "
                    f"dhi.io/cgr.dev. Approved exception: {fallback_reason}"
                )
                ET.SubElement(tc, "skipped", type="approved-fallback", message=msg)
                sarif_results.append(
                    {
                        "ruleId": "TRUSTED-REG-002",
                        "level": "warning",
                        "message": {"text": msg},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": ref.source_file},
                                    "region": {"startLine": ref.line},
                                }
                            }
                        ],
                    }
                )
            else:
                untrusted_count += 1
                msg = (
                    f"Untrusted image '{ref.image}' in {ref.context} ({ref.source_file}:{ref.line}). "
                    f"Must use a hardened registry ({', '.join(trusted)}) or be explicitly documented "
                    f"in compliance/trusted-registries.yaml."
                )
                add_failure(tc, "TRUSTED-REG-001", "untrusted-registry", msg, ref.source_file, ref.line)

        if ref.is_ci_job:
            pin_tc = ET.SubElement(
                testsuite,
                "testcase",
                classname=ref.source_file,
                name=f"[CI-PIN-001] {ref.context} @sha256 digest pin",
            )
            if not DIGEST_RE.search(ref.image):
                msg = (
                    f"Unpinned CI container image '{ref.image}' in {ref.context} "
                    f"({ref.source_file}:{ref.line}). Every CI image/service must end with @sha256:<64-hex>."
                )
                add_failure(pin_tc, "CI-PIN-001", "unpinned-ci-image", msg, ref.source_file, ref.line)

    # 2. Static fallback job variable isolation + script supply-chain checks
    for job in real_jobs:
        effective_isolated = job.inherit_variables_false or any(
            anchors[a].inherit_variables_false for a in job.merged_anchors if a in anchors
        )

        if job.stage in STATIC_STAGES:
            for ref in job.images:
                if not any(ref.image.startswith(prefix) for prefix in trusted):
                    iso_tc = ET.SubElement(
                        testsuite,
                        "testcase",
                        classname=ci_path.name,
                        name=f"[CI-ISOLATE-001] job:{job.name} inherit:variables:false",
                    )
                    if not effective_isolated:
                        msg = (
                            f"Static job '{job.name}' (stage '{job.stage}') uses external fallback image "
                            f"'{ref.image}' without `inherit: variables: false` ({ci_path.name}:{job.line})."
                        )
                        add_failure(iso_tc, "CI-ISOLATE-001", "missing-variable-isolation", msg, ci_path.name, job.line)

        commands = coalesce_continuations(job.script_lines)
        pipe_tc = ET.SubElement(
            testsuite,
            "testcase",
            classname=ci_path.name,
            name=f"[CI-SCRIPT-001] job:{job.name} no-remote-pipe-to-shell",
        )
        for cmd_line, cmd in commands:
            if PIPE_TO_SHELL_RE.search(cmd):
                msg = (
                    f"Job '{job.name}' pipes remote download directly into a shell/interpreter "
                    f"({ci_path.name}:{cmd_line}): {cmd}"
                )
                add_failure(pipe_tc, "CI-SCRIPT-001", "remote-pipe-to-shell", msg, ci_path.name, cmd_line)

        pip_cmds = [(ln, c) for ln, c in commands if PIP_INSTALL_RE.search(c)]
        uv_cmds = [(ln, c) for ln, c in commands if UV_CMD_RE.search(c)]
        if pip_cmds or uv_cmds:
            pip_tc = ET.SubElement(
                testsuite,
                "testcase",
                classname=ci_path.name,
                name=f"[CI-SCRIPT-002] job:{job.name} hash-verified-python-deps",
            )
            for cmd_line, cmd in pip_cmds:
                has_hashes = "--require-hashes" in cmd
                is_local_editable = "--no-deps" in cmd and ("-e ." in cmd or "--editable ." in cmd)
                if not (has_hashes or is_local_editable):
                    msg = (
                        f"Job '{job.name}' runs `pip install` without `--require-hashes` "
                        f"({ci_path.name}:{cmd_line}): {cmd}"
                    )
                    add_failure(pip_tc, "CI-SCRIPT-002", "unhashed-pip-install", msg, ci_path.name, cmd_line)
            for cmd_line, cmd in uv_cmds:
                if "--frozen" not in cmd and "--locked" not in cmd:
                    msg = (
                        f"Job '{job.name}' runs `uv` without `--frozen` or `--locked` "
                        f"({ci_path.name}:{cmd_line}): {cmd}"
                    )
                    add_failure(pip_tc, "CI-SCRIPT-002", "unlocked-uv-command", msg, ci_path.name, cmd_line)

    total_tests = len(testsuite.findall("testcase"))
    testsuite.set("tests", str(total_tests))
    testsuite.set("failures", str(failures))
    testsuite.set("skipped", str(skipped))
    testsuite.set("errors", "0")

    junit_out.parent.mkdir(parents=True, exist_ok=True)
    tree = ET.ElementTree(testsuite)
    ET.indent(tree, space="  ")
    tree.write(junit_out, encoding="utf-8", xml_declaration=True)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ci-pipeline-and-registry-compliance",
                        "rules": SARIF_RULES,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    sarif_out.parent.mkdir(parents=True, exist_ok=True)
    sarif_out.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")

    print(
        f"[ci-compliance] Checked {len(all_refs)} image(s) ({hardened_count} hardened, "
        f"{fallback_count} approved fallback, {untrusted_count} untrusted) and {len(real_jobs)} CI job(s): "
        f"{failures} blocking failure(s)"
    )
    return 1 if failures > 0 else 0


def main() -> int:
    root = Path(".")
    junit_out = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "reports" / "trusted-registries-junit.xml"
    sarif_out = Path(sys.argv[2]) if len(sys.argv) > 2 else root / "reports" / "trusted-registries.sarif"
    return run_compliance_check(root, junit_out, sarif_out)


if __name__ == "__main__":
    sys.exit(main())
