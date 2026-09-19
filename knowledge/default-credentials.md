# Default and weak credentials (generic)

**What this is.** Generic, target-neutral material for *authorised* testing: the credential
pairs that products of a given **class** ship with, and the order in which it is worth trying
them.  It is **input material a model may draw on**, never a decision the platform makes: the
run never authenticates on its own, never invents a credential, and never keeps a per-target
password list.

**Read this with the operator's own credentials first.** If the engagement already carries
operator-provided credentials (authorisation notes, the asset page, the scope snapshot), those
outrank everything below — someone already knows this target's answer.

## Ordering heuristics

1. **Credentials the operator supplied for this target.** Already an answer; use them first.
2. **The class's vendor default.** Appliances, network gear, CI servers, monitoring stacks and
   database consoles ship a documented first-login account; the console, model name, serial or
   hostname is often both the account and the password.
3. **The class's development default.** Web frameworks, CMS installers and demo bundles ship
   an installer-created administrator account so that a fresh install is reachable.
4. **The obvious pair for the product's own name or role** — the product name, the product name
   plus a year, the same token twice.
5. **Weak-but-common values**, most likely first: a short dictionary of the values that appear
   across breach corpora.  Breadth here is cheap; the run's own attempt budget is what keeps it
   honest.

## Common pairs by class

| Class | Pairs worth trying, most likely first |
|---|---|
| Administrative console / appliance UI | `admin` / `admin` · `admin` / `password` · `administrator` / `administrator` · `root` / `root` · `root` / `toor` · `admin` / the device model · `admin` / the device serial or hostname |
| CMS / portal / wiki installer | `admin` / `admin` · `admin` / `password` · `admin` / `changeme` · `admin` / `password123` · the installer's own product-name default |
| Web framework / demo bundle | `admin` / `admin` · `test` / `test` · `guest` / `guest` · `user` / `user` · `demo` / `demo` · `admin` / `admin123` |
| Database / middleware console | `admin` / `admin` · `sa` / (blank or `sa`) · `postgres` / `postgres` · `root` / `root` · `admin` / `admin123` |
| CI / monitoring / registry | `admin` / `admin` · `admin` / the service name · `root` / `root` · the service's documented bootstrap token as the password |
| Router / switch / firewall | `admin` / `admin` · `admin` / `password` · the documented model default · the printed serial |

A blank password is a real answer on some installer-created accounts; try it once, in order.
The same token in both fields is common enough to try early; so is appending a year or a digit.

## How to try them (this matters more than the list)

* **The choice is yours, and so is the stopping point.** The run gives you a bounded number of
  attempts; spending them is a decision, not a reflex.
* **One candidate per attempt**, most likely first, with a one-line `why` for the pair — which
  basis it comes from (operator-supplied, the class's vendor default, the product name, a weak
  common value).  A pair with no basis is a guess and reads like one in the report.
* **Read the answer and react.** A lockout, a CAPTCHA, a rate-limit page or a changed response
  shape means stop or slow down — the wall is the gate answering, and hammering it is both a
  scope problem and a wrong conclusion.
* **A login that succeeds is evidence, not a finding.** Record the session it establishes; the
  classes behind the wall still have to be proved on their own evidence, and they are the reason
  this step exists.
* **Record the attempts.** The engagement's coverage reading counts them; a wall with a
  documented "tried nothing" is a different gap from a wall that was tried and held.

## When it does not apply

If the target is a real client's production system, the same list applies **only** when the
authorisation explicitly allows credential testing.  Where it does not, the honest result is a
named gap ("login-walled surface, credential testing not authorised"), not a quiet zero.
