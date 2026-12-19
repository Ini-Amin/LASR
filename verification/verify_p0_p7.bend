import Base

# Offline P0-P7 verification orchestrator written in Bend.
# Run from the repository root:
#   bend verification/verify_p0_p7.bend
# It parses the roadmap/README phase statuses, executes the local regression
# gate, and fails if any check or command exits non-zero.

type StepOut is Data:
  StepOut{text: String, ok: Bool}

type DocCheck is Data:
  DocCheck{report: String, ok: Bool}

type PhaseCheck is Data:
  PhaseCheck{line: String, ok: Bool}

def out_text(o: StepOut) -> String:
  StepOut{text, ok} = o
  text

def out_ok(o: StepOut) -> Bool:
  StepOut{text, ok} = o
  ok

def dc_report(d: DocCheck) -> String:
  DocCheck{report, ok} = d
  report

def dc_ok(d: DocCheck) -> Bool:
  DocCheck{report, ok} = d
  ok

def pc_line(p: PhaseCheck) -> String:
  PhaseCheck{line, ok} = p
  line

def pc_ok(p: PhaseCheck) -> Bool:
  PhaseCheck{line, ok} = p
  ok

def ok_code(ok: Bool) -> U32:
  match ok:
    case True{}:
      0
    case False{}:
      1

def ok_text(ok: Bool) -> String:
  match ok:
    case True{}:
      "PASS"
    case False{}:
      "FAIL"

# State for phase status scanning:
#   0n = heading/row not found
#   1n = found, not marked SHIPPED
#   2n = found, marked SHIPPED
def state_for_shipped(has_shipped: Bool) -> Nat:
  match has_shipped:
    case True{}:
      2n
    case False{}:
      1n

def state_for_prefix(has_prefix: Bool, line: String) -> Nat:
  match has_prefix:
    case True{}:
      state_for_shipped(String.contains(line, "SHIPPED"))
    case False{}:
      0n

def status_step(state: Nat, +line: String, prefix: String) -> Nat:
  match state:
    case 0n:
      state_for_prefix(String.starts_with(line, prefix), line)
    case 2n+p:
      state
    case 1n+p:
      state

def status_scan(+lines: List<&2, String>, +prefix: String, state: Nat) -> Nat:
  match lines:
    case Nil{}:
      state
    case Con{h, t}:
      status_scan(t, prefix, status_step(state, h, prefix))

def status_name(state: Nat) -> String:
  match state:
    case 0n:
      "MISSING"
    case 2n+p:
      "SHIPPED"
    case 1n+p:
      "PLANNED"

def expected_state(exp: Bool) -> Nat:
  match exp:
    case True{}:
      2n
    case False{}:
      1n

def expected_name(exp: Bool) -> String:
  match exp:
    case True{}:
      "SHIPPED"
    case False{}:
      "PLANNED"

def phase_ok(+rm: Nat, rd: Nat, exp: Bool) -> Bool:
  same = Nat.is_eq(rm, rd)
  correct = Nat.is_eq(rm, expected_state(exp))
  Bool.and(same, correct)

def check_one(
  +rm_lines: List<&2, String>,
  +rd_lines: List<&2, String>,
  label: String,
  +rm_prefix: String,
  rd_prefix: String,
  +exp: Bool
) -> PhaseCheck:
  +rm = status_scan(rm_lines, rm_prefix, 0n)
  +rd = status_scan(rd_lines, rd_prefix, 0n)
  +ok = phase_ok(rm, rd, exp)
  line = label ++ ": roadmap=" ++ status_name(rm) ++ " readme=" ++ status_name(rd)
    ++ " expected=" ++ expected_name(exp) ++ " " ++ ok_text(ok)
  PhaseCheck{line, ok}

def all8(a: Bool, b: Bool, c: Bool, d: Bool, e: Bool, f: Bool, g: Bool, h: Bool) -> Bool:
  Bool.and(a, Bool.and(b, Bool.and(c, Bool.and(d,
    Bool.and(e, Bool.and(f, Bool.and(g, h)))))))

def check_docs(
  +rm_lines: List<&2, String>,
  +rd_lines: List<&2, String>
) -> DocCheck:
  +pc0 = check_one(rm_lines, rd_lines, "P0", "## P0 ", "| P0 ", True{})
  +pc1 = check_one(rm_lines, rd_lines, "P1", "## P1 ", "| P1 ", True{})
  +pc2 = check_one(rm_lines, rd_lines, "P2", "## P2 ", "| P2 ", True{})
  +pc3 = check_one(rm_lines, rd_lines, "P3", "## P3 ", "| P3 ", True{})
  +pc4 = check_one(rm_lines, rd_lines, "P4", "## P4 ", "| P4 ", True{})
  +pc5 = check_one(rm_lines, rd_lines, "P5", "## P5 ", "| P5 ", True{})
  +pc6 = check_one(rm_lines, rd_lines, "P6", "## P6 ", "| P6 ", False{})
  +pc7 = check_one(rm_lines, rd_lines, "P7", "## P7 ", "| P7 ", False{})
  report = "P0-P7 status (Bend-parsed docs/roadmap.md and README.md):\n"
    ++ pc_line(pc0) ++ "\n" ++ pc_line(pc1) ++ "\n" ++ pc_line(pc2) ++ "\n"
    ++ pc_line(pc3) ++ "\n" ++ pc_line(pc4) ++ "\n" ++ pc_line(pc5) ++ "\n"
    ++ pc_line(pc6) ++ "\n" ++ pc_line(pc7)
  ok = all8(pc_ok(pc0), pc_ok(pc1), pc_ok(pc2), pc_ok(pc3),
            pc_ok(pc4), pc_ok(pc5), pc_ok(pc6), pc_ok(pc7))
  DocCheck{report, ok}

def done_step(label: String, v: U32 & (String & String)) -> StepOut:
  (+st, (so, se)) = v
  ok = U32.is_zero(st)
  line = label ++ ": exit=" ++ U32.show(st)
    ++ " stdout=[" ++ String.take(so, 3000n)
    ++ "] stderr=[" ++ String.take(se, 600n) ++ "]"
  StepOut{line, ok}

def fail_message(label: String, e: U32 & String) -> String:
  (code, msg) = e
  label ++ ": start failed " ++ U32.show(code) ++ " " ++ msg

def handle(
  label: String,
  r: Result<&1, &1, U32 & String, U32 & (String & String)>
) -> IO(U32):
  match r:
    case Fail{e}:
      do IO<U32>:
        IO.print(fail_message(label, e))
        return 1
    case Done{v}:
      do IO<U32>:
        +o : StepOut = done_step(label, v)
        IO.print(out_text(o))
        return ok_code(out_ok(o))

def run_step(
  label: String,
  program: String,
  args: List<String>,
  max_out: U32,
  timeout_ms: U32
) -> IO(U32):
  do IO<U32>:
    r : Result<&1, &1, U32 & String, U32 & (String & String)> <-
      Process.run(program, args, "", max_out, timeout_ms)
    st : U32 <- handle(label, r)
    return st

def read_lines(program: String, args: List<String>) -> IO(List<&2, String>):
  do IO<List<&2, String>>:
    v : U32 & (String & String) <-
      IO.try(U32 & (String & String),
              Process.run(program, args, "", 200000, 10000))
    text : String = Pair.fst(String, String, Pair.snd(U32, String & String, v))
    return String.lines(text)

def finish(ok: Bool) -> IO(Unit):
  match ok:
    case True{}:
      IO.print("BEND P0-P7 VERIFICATION: PASS")
    case False{}:
      IO.die(Unit, 1, "BEND P0-P7 VERIFICATION: FAIL")

def main() -> IO(Unit):
  do IO<Unit>:
    rm_lines : List<&2, String> <-
      read_lines("grep", ["-E", "^## P[0-7] ", "docs/roadmap.md"])
    rd_lines : List<&2, String> <-
      read_lines("grep", ["-E", "^[|] P[0-7] ", "README.md"])
    +dc : DocCheck = check_docs(rm_lines, rd_lines)
    IO.print(dc_report(dc))

    s0 : U32 <- run_step(
      "pytest (full suite)",
      "env",
      ["-u", "HTTP_PROXY", "-u", "HTTPS_PROXY", "-u", "ALL_PROXY",
       "-u", "http_proxy", "-u", "https_proxy", "-u", "all_proxy",
       "python3", "-m", "pytest", "--basetemp=.bend-verify/pytest"],
      4000000,
      900000)

    s1 : U32 <- run_step(
      "node tests",
      "node",
      ["--test", "tests/dashboard_controls.test.mjs",
       "tests/dashboard_lookup.test.mjs", "tests/dashboard_reports.test.mjs"],
      100000,
      120000)

    s2 : U32 <- run_step(
      "release gate",
      "python3",
      ["-m", "lasr.release_gate"],
      20000,
      60000)

    s3 : U32 <- run_step(
      "report privacy evaluation",
      "python3",
      ["benchmarks/report_privacy.py", "--label", "current", "--require-all"],
      40000,
      120000)

    s4 : U32 <- run_step(
      "P5 TTDA synthetic benchmark",
      "python3",
      ["-m", "lasr.ttda_benchmark",
       "--work-dir", ".bend-verify/ttda-work",
       "--out-json", ".bend-verify/ttda-result.json",
       "--out-md", ".bend-verify/ttda-result.md"],
      40000,
      180000)

    s5 : U32 <- run_step(
      "cross-model capability matrix slice",
      "python3",
      ["verification/cross_model_regression.py",
       "--out", ".bend-verify/cross-model.json"],
      40000,
      120000)

    ok0 : Bool = dc_ok(dc)
    ok1 : Bool = Bool.and(ok0, U32.is_zero(s0))
    ok2 : Bool = Bool.and(ok1, U32.is_zero(s1))
    ok3 : Bool = Bool.and(ok2, U32.is_zero(s2))
    ok4 : Bool = Bool.and(ok3, U32.is_zero(s3))
    ok5 : Bool = Bool.and(ok4, U32.is_zero(s4))
    ok6 : Bool = Bool.and(ok5, U32.is_zero(s5))
    finish(ok6)
