"""Check the nonempty MCOPY extent and gas model with /usr/bin/python3 + python3-z3.

The interpreter tests exercise the real allocation and byte movement. These
lemmas cover the integer arithmetic after slow_mcopy's operand checks.
"""
from z3 import And, If, Ints, Not, Or, Solver, sat, unsat


def check(label, assumptions, counterexample, expected=unsat):
    solver = Solver()
    solver.set(timeout=15000)
    solver.add(*assumptions, counterexample)
    result = solver.check()
    if result != expected:
        details = solver.model() if result == sat else solver.reason_unknown()
        raise SystemExit(f"{label}: {result}, expected {expected}: {details}")
    print(f"{label}: {result}")


src, dst, n, old, new, gas = Ints("src dst n old new gas")
limit = 1 << 32
bounds = [0 <= src, src <= limit, 0 <= dst, dst <= limit, 0 < n, n <= limit]
end = If(dst > src, dst, src) + n
words = (end + 31) / 32
copied = (n + 31) / 32
check("least word extent covering both intervals", bounds,
      Or(32 * words < src + n, 32 * words < dst + n,
         And(32 * (words - 1) >= src + n, 32 * (words - 1) >= dst + n)))
check("rounding and extent bounds", bounds,
      Or(end + 31 >= 2**64, words > 2**28, copied > 2**27,
         32 * copied < n, 32 * (copied - 1) >= n))
check("control: destination alone can omit source", bounds,
      32 * ((dst + n + 31) / 32) < src + n, sat)
check("control: floor omits a partial word", bounds, 32 * (n / 32) < n, sat)


def cost(w):
    return 3 * w + w * w / 512


# An already large enough memory has new == old and no expansion charge.
growth = [0 <= old, old <= new, new <= 2**28]
delta = cost(new) - cost(old)
check("quadratic pricing is monotone and fits", growth,
      Or(new * new >= 2**64, cost(new) >= 2**63, delta < 0))
fee, expansion = Ints("fee expansion")
check("two charges iff total affordable",
      [0 <= gas, gas < 2**63, 0 <= expansion, expansion < 2**63,
       0 <= fee, fee <= 3 * 2**27],
      And(gas >= expansion, gas - expansion >= fee) != (gas >= expansion + fee))
