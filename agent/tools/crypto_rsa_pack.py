from __future__ import annotations

import math
from collections import Counter
from collections.abc import Mapping
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import descriptor
from agent.tools.capability_packs import CapabilityPack
from agent.kernel.execution_limits import raise_if_deadline_expired


RSA_INTEGER_BITS_LIMIT = 16384
TRIAL_DIVISION_LIMIT = 50000
FERMAT_ITERATIONS = 20000
POLLARD_ITERATIONS = 20000
WIENER_CONVERGENTS = 256
_SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53)


def _probable_prime(value: int) -> bool:
    raise_if_deadline_expired()
    if value < 2:
        return False
    for prime in _SMALL_PRIMES:
        if value == prime:
            return True
        if value % prime == 0:
            return False
    odd = value - 1
    shifts = 0
    while odd % 2 == 0:
        shifts += 1
        odd //= 2
    bases = (
        (2, 325, 9375, 28178, 450775, 9780504, 1795265022)
        if value < 1 << 64
        else _SMALL_PRIMES
    )
    for base in bases:
        raise_if_deadline_expired()
        if base % value == 0:
            continue
        current = pow(base, odd, value)
        raise_if_deadline_expired()
        if current in {1, value - 1}:
            continue
        for _ in range(shifts - 1):
            raise_if_deadline_expired()
            current = pow(current, 2, value)
            raise_if_deadline_expired()
            if current == value - 1:
                break
        else:
            return False
    return True


def _find_factor(value: int, budget: dict[str, int]) -> tuple[int, str]:
    raise_if_deadline_expired()
    if value % 2 == 0:
        return 2, "small_factor"
    if value % 3 == 0:
        return 3, "small_factor"
    factor = 5
    step = 2
    limit = min(TRIAL_DIVISION_LIMIT, math.isqrt(value))
    iterations = 0
    while factor <= limit and budget["remaining"] > 0:
        if iterations % 128 == 0:
            raise_if_deadline_expired()
        if value % factor == 0:
            return factor, "trial_division"
        factor += step
        step = 6 - step
        budget["remaining"] -= 1
        iterations += 1
    if budget["remaining"] <= 0:
        return 0, ""

    root = math.isqrt(value)
    if root * root == value and root > 1:
        return root, "perfect_square"
    if root * root < value:
        root += 1
    for index in range(min(FERMAT_ITERATIONS, budget["remaining"])):
        if index % 128 == 0:
            raise_if_deadline_expired()
        delta = root * root - value
        other = math.isqrt(delta) if delta >= 0 else -1
        if other > 0 and other * other == delta:
            factor = root - other
            if 1 < factor < value and value % factor == 0:
                return factor, "fermat"
        root += 1
        budget["remaining"] -= 1
    if budget["remaining"] <= 0:
        return 0, ""

    for constant in (1, 3, 5, 7, 11):
        x_value = 2
        y_value = 2
        divisor = 1
        for index in range(min(POLLARD_ITERATIONS // 5, budget["remaining"])):
            if index % 128 == 0:
                raise_if_deadline_expired()
            x_value = (x_value * x_value + constant) % value
            y_value = (y_value * y_value + constant) % value
            y_value = (y_value * y_value + constant) % value
            divisor = math.gcd(abs(x_value - y_value), value)
            budget["remaining"] -= 1
            if divisor == 1:
                continue
            if 1 < divisor < value:
                return divisor, "pollard_rho"
            break
        if budget["remaining"] <= 0:
            break
    return 0, ""


def _bounded_factorization(value: int) -> tuple[dict[int, int], list[int], str]:
    counts: Counter[int] = Counter()
    unresolved: list[int] = []
    methods: list[str] = []
    budget = {"remaining": 120000}

    def split(current: int, multiplier: int = 1) -> None:
        raise_if_deadline_expired()
        if current == 1:
            return
        if _probable_prime(current):
            counts[current] += multiplier
            return
        root = math.isqrt(current)
        if root * root == current and root > 1:
            split(root, multiplier * 2)
            return
        factor, method = _find_factor(current, budget)
        if not factor or factor <= 1 or factor >= current:
            counts[current] += multiplier
            unresolved.append(current)
            return
        if method:
            methods.append(method)
        split(factor, multiplier)
        split(current // factor, multiplier)

    split(value)
    return dict(sorted(counts.items())), sorted(set(unresolved)), methods[0] if methods else "none"


def _wiener_private_exponent(n: int, e: int) -> tuple[int, int, int] | None:
    numerator, remainder = e, n
    previous_num, current_num = 0, 1
    previous_den, current_den = 1, 0
    for index in range(WIENER_CONVERGENTS):
        if index % 16 == 0:
            raise_if_deadline_expired()
        if remainder == 0:
            break
        quotient, next_remainder = divmod(numerator, remainder)
        numerator, remainder = remainder, next_remainder
        previous_num, current_num = current_num, quotient * current_num + previous_num
        previous_den, current_den = current_den, quotient * current_den + previous_den
        k = current_num
        d = current_den
        if not k or not d or (e * d - 1) % k:
            continue
        phi = (e * d - 1) // k
        coefficient = n - phi + 1
        discriminant = coefficient * coefficient - 4 * n
        if discriminant < 0:
            continue
        root = math.isqrt(discriminant)
        if root * root != discriminant or (coefficient + root) % 2:
            continue
        p = (coefficient + root) // 2
        q = (coefficient - root) // 2
        if p > 1 and q > 1 and p * q == n:
            return min(p, q), max(p, q), d
    return None


def _phi_from_factors(factors: Mapping[int, int]) -> int:
    phi = 1
    for prime, multiplicity in factors.items():
        phi *= pow(prime, multiplicity - 1) * (prime - 1)
    return phi


def inspect_rsa(
    arguments: Mapping[str, Any],
) -> Mapping[str, Any]:
    raise_if_deadline_expired()
    n = arguments.get("n")
    if isinstance(n, bool) or not isinstance(n, int):
        raise CapabilityArgumentError("n must be an integer")
    if n < 2 or n.bit_length() > RSA_INTEGER_BITS_LIMIT:
        raise CapabilityArgumentError(
            f"n bit length must be between 2 and {RSA_INTEGER_BITS_LIMIT}"
        )
    raw_e = arguments.get("e")
    e: int | None = None
    if raw_e is not None:
        if isinstance(raw_e, bool) or not isinstance(raw_e, int):
            raise CapabilityArgumentError("e must be an integer")
        if raw_e < 2 or raw_e.bit_length() > RSA_INTEGER_BITS_LIMIT:
            raise CapabilityArgumentError(
                f"e bit length must be between 2 and {RSA_INTEGER_BITS_LIMIT}"
            )
        e = raw_e

    factors: dict[int, int] = {}
    unresolved: list[int] = []
    method = "none"
    probable_prime_n = _probable_prime(n)
    if not probable_prime_n:
        factors, unresolved, method = _bounded_factorization(n)
    wiener_private: int | None = None
    if e is not None and unresolved and len(unresolved) == 1 and unresolved[0] == n:
        wiener = _wiener_private_exponent(n, e)
        if wiener is not None:
            p, q, wiener_private = wiener
            factors = {p: 1, q: 1}
            unresolved = []
            method = "wiener"

    phi: int | None = None
    private_exponent: int | None = None
    invertible: bool | None = None
    if factors and not unresolved:
        phi = _phi_from_factors(factors)
        if e is not None and phi > 1:
            invertible = math.gcd(e, phi) == 1
            if invertible:
                private_exponent = pow(e, -1, phi)
    if wiener_private is not None:
        private_exponent = wiener_private

    e_checks: dict[str, Any] = {}
    if e is not None:
        e_checks = {
            "odd": e % 2 == 1,
            "greater_than_one": e > 1,
            "gcd_with_modulus": str(math.gcd(e, n)),
            "gcd_with_modulus_is_one": math.gcd(e, n) == 1,
            "bit_length": e.bit_length(),
        }
    checks = {
        "modulus_greater_than_one": n > 1,
        "modulus_odd": n % 2 == 1,
        "modulus_probable_prime": probable_prime_n,
        "public_exponent": e_checks,
    }
    two_prime_semiprime: bool | None = None
    if factors and not unresolved:
        two_prime_semiprime = len(factors) == 2 and all(
            multiplicity == 1 for multiplicity in factors.values()
        )
    valid_candidate = bool(
        n > 2
        and n % 2 == 1
        and not probable_prime_n
        and two_prime_semiprime is not False
        and (e is None or (e >= 3 and e % 2 == 1 and math.gcd(e, n) == 1))
    )
    factor_rows = [
        {
            "value": str(factor),
            "multiplicity": multiplicity,
            "probable_prime": _probable_prime(factor),
        }
        for factor, multiplicity in sorted(factors.items())
    ]
    if unresolved:
        for factor in unresolved:
            if factor not in factors:
                factor_rows.append(
                    {
                        "value": str(factor),
                        "multiplicity": 1,
                        "probable_prime": _probable_prime(factor),
                        "unresolved": True,
                    }
                )
    payload = {
        "modulus_bits": n.bit_length(),
        "modulus_hex": hex(n),
        "public_exponent": e,
        "valid_rsa_candidate": valid_candidate,
        "two_prime_semiprime": two_prime_semiprime,
        "checks": checks,
        "factorization_attempt": {
            "method": method,
            "completed": bool(factors and not unresolved),
            "bounded": True,
            "trial_division_limit": TRIAL_DIVISION_LIMIT,
            "fermat_limit": FERMAT_ITERATIONS,
            "pollard_rho_limit": POLLARD_ITERATIONS,
            "wiener_convergent_limit": WIENER_CONVERGENTS,
        },
        "factors": factor_rows,
        "unresolved_factors": [str(item) for item in unresolved],
        "phi": str(phi) if phi is not None else "",
        "public_exponent_invertible": invertible,
        "private_exponent_d": (
            str(private_exponent) if private_exponent is not None else ""
        ),
    }
    if probable_prime_n:
        summary = f"{n.bit_length()}-bit modulus is probable prime, not an RSA semiprime"
    elif factors and not unresolved:
        summary = f"factored modulus into {len(factor_rows)} prime power(s) via {method}"
    else:
        summary = "no factor recovered within deterministic bounded analysis"
    return {
        "kind": "crypto_rsa_analysis",
        "status": "ok",
        "summary": summary,
        "payload": payload,
    }


def build_crypto_rsa_pack() -> CapabilityPack:
    def handler(arguments, task, provider):
        del task, provider
        return inspect_rsa(arguments)

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="crypto-rsa",
            domains=("cryptography", "crypto", "rsa", "number-theory"),
            description="Bounded RSA modulus and public-exponent structural analysis.",
            capabilities=(
                descriptor(
                    "crypto.rsa.inspect",
                    ("cryptography", "crypto", "rsa"),
                    "Inspect RSA modulus structure with bounded trial division, Fermat, Pollard-rho and Wiener analysis.",
                    input_schema={
                        "n": {"type": "integer", "required": True},
                        "e": {"type": "integer", "required": False},
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "crypto.rsa.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: handler,
            }
        },
    )
