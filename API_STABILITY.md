# API Stability Guarantees

The following **public imports** from `rbacx` are preserved in **2.0.0**.

RBACX 2.0.0 is a **major security release**: it changes some runtime
authorization and validation behavior. See [the upgrade guide](docs/migration_1_to_2.md)
for potential breaking changes. Import stability is not a promise of identical
behavior across a major version.

```python
from rbacx import Guard
from rbacx import Subject
from rbacx import Action
from rbacx import Resource
from rbacx import Context
from rbacx import Decision
from rbacx import RuleTrace
from rbacx import HotReloader
from rbacx import load_policy
from rbacx import core
from rbacx import adapters
from rbacx import storage
from rbacx import obligations
from rbacx import __version__
```

**We guarantee:**
- The names and import paths above remain unchanged throughout the released `1.x` series and remain available in `2.0.0`.
- Future removal of these root imports follows the [deprecation policy](DEPRECATION.md)
(except critical security changes).

> Subpackages (`rbacx.core`, `rbacx.policy`, `rbacx.adapters`, etc.) may evolve faster. Only the **root imports** listed above are covered by this compatibility promise.

The advertised `core`, `adapters`, `storage`, and `obligations` subpackages are
also accessible as attributes immediately after `import rbacx`, and through
`from rbacx import *`. These root exports do not import optional web or
relationship provider dependencies.
