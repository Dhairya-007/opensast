# Deliberately vulnerable fixture

Every file here contains a real, intentional flaw. It exists so OpenSAST's
engines and merge logic can be exercised end to end against known-bad input.

**Do not copy anything from this directory into real code.**

## Why there are no credentials here

An earlier version of this fixture carried fabricated API keys so that gitleaks
had something to find. They are gone, and will not come back.

A repository should not contain strings that secret scanners recognise, even
invented ones. GitHub push protection correctly rejected them, and the ways
around that are all worse than the problem: allow-listing teaches people to
click past the warning this project exists to raise, and assembling the values
from fragments is simply evading a security control.

So this fixture covers code flaws, insecure configuration and vulnerable
dependencies. The gitleaks parser is tested separately, in `src/engines.rs`,
against captured output from a real run — which exercises the code without
committing anything scannable.

To see secret detection end to end, point OpenSAST at a repository of your own:

```sh
opensast scan ~/code/some-project --engines gitleaks
```
