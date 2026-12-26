# Crabby Calculator

Standalone calculator for the Crabby suite: standard and
scientific keypads over a real expression engine, a history
tape, memory register, unit converter, programmer mode
(bases, word sizes, bitwise ops, clickable bit grid),
multi-function graphing of expressions in x, and a
date/statistics/loan
tab — on the
shared Crabby UI engine (own platform/render/text/theme
crates, pure Rust, no frameworks, no webview, no new
dependencies, no emojis).

The crate is intentionally standalone for now: it carries its
own empty `[workspace]` table so it builds without touching
the root workspace. Suite integration only needs to add
`crates/crabby-calculator` to the root members list (and drop
that table and this crate's `Cargo.lock`).

## Run

```sh
cargo run --manifest-path crates/crabby-calculator/Cargo.toml
cargo run --manifest-path crates/crabby-calculator/Cargo.toml -- --demo
cargo run --manifest-path crates/crabby-calculator/Cargo.toml -- --theme glass --tab programmer --render out.png
```

## Window

Light, Dark and Glass themes in the unified Crabby look
(navy title/status bands, small crab mark, floating mode
command pill, cream/deep-navy canvas; display/history
content stays opaque in Glass). The accent family follows
the shared `appearance.accent` setting
(`CRABBY_CALCULATOR_ACCENT=coral|teal|navy` overrides for
QA), and density follows the shared density settings.
Tabs: Standard, Scientific, Units, Programmer, Graphing,
Date & Stats. History tape on the right; click an entry to
reuse its result. Screenshot QA:
`CRABBY_CALCULATOR_RENDER_SIZE=2560x1440` +
`CRABBY_CALCULATOR_RENDER_STATE=<state>` with `--render`;
the committed set lives in `screenshots/`.

- Type expressions on the keyboard (`2pi`, `sin(30)`,
  `3(1+2)`, `10 mod 3`, `50%`), Enter evaluates, Backspace
  deletes a token, Esc clears, Ctrl+C copies the result,
  Ctrl+V pastes an expression.
- Keyboard focus / assistive tech: Tab and Shift+Tab move
  through every control (theme switcher, tab strip, the
  active tab's controls, history tape) with a visible focus
  ring; arrows move within roving groups (keypad, memory,
  unit lists, programmer bases/word sizes/bit grid, graph
  legend, history) and arrowing onto a tab selects it;
  Enter/Space activates the keyboard-focused control, Alt+C
  jumps to Copy. Typing or clicking restores Enter=evaluate,
  so the type-and-Enter flow is unchanged. Every control
  registers an accessible name/role/state (`push_semantic`:
  spoken key names like "Divide", radio groups for
  base/word/unit choices, toggle bits and graph visibility,
  disabled memory/hex digits), and the semantics tree is
  published to the AT-SPI bridge on Unix
  (`CRABBY_A11Y_DISABLE=1` opts out): AT can invoke actions
  and set the text of the expression, graph, unit-value and
  dataset fields through the same paths as keyboard input.
  High-contrast / reduced-transparency preferences come from
  the shared Crabby settings file. Not yet verified with a
  real screen reader.
- Multi-argument functions by typing/paste (also in graphing
  expressions and the agent API): variadic `min`/`max`/`gcd`/
  `lcm`/`hypot`/`sum`/`mean`/`avg`/`product`/`median`,
  two-argument `ncr`/`npr`/`atan2` (angle mode honoured)/
  `logb(x, base)`/`nthroot(x, n)` (negative x needs an odd
  integer index)/`pow`, and `clamp(x, lo, hi)`. Aggregates are
  overflow-safe where the true result is in range
  (`mean(1e308,1e308)` is `1e308`); intermediate overflow
  elsewhere is a typed error, never laundered back into range
  by an enclosing call (`min(10^400,5)` errors).
- Single-argument depth by typing/paste: reciprocal trig
  `sec`/`csc`/`cot` and inverses `asec`/`acsc`/`acot` (angle
  mode honoured, poles are domain errors), reciprocal
  hyperbolic `sech`/`csch`/`coth`, `log10`, `exp2`, `expm1`,
  `log1p` (small-argument precision), and `deg`/`rad` angle
  conversion independent of the angle mode. Constants `pi`,
  `e`, `tau`, `phi`, `egamma`. Inside these calls a comma
  separates arguments, so thousands grouping is not recognised
  there (`min(1,234)` is 1; write `min(1234, 5)`); everywhere
  else commas still group thousands (`1,234+1`, `sqrt(1,234)`).
  Wrong argument counts are a typed error, `gcd`/`lcm`/`ncr`/
  `npr` need integer arguments, and results past the finite or
  exact-integer range report overflow instead of a rounded or
  infinite value. The Scientific tab also has a multi-argument
  key strip (current value becomes the first argument) with a
  comma key that is only enabled inside such a call.
- Function keys wrap the current expression after an operand
  (`2+3` then `sqrt` gives `sqrt(2+3)`), or insert an open
  call at an operand start. Equals auto-closes parentheses.
  Expressions are capped (436 characters, 64-deep nesting;
  deeper pasted input is kept for editing but not evaluated)
  so history entries always fit the store file. A minus
  after `*`/`/`/`^`/`,` starts a negative operand (`2*-3`,
  `min(2,-3)`). Memory recall replaces the number being
  typed (never merges digits into it), and the memory
  register only ever holds a finite value: an overflowing
  M+/M- reports out-of-range and keeps the old register.
  Paste translates calculator glyphs (`× ÷ − π √`, fullwidth
  digits/operators) instead of dropping them.
- Number theory by typing/paste: `isprime`/`nextprime`/
  `prevprime`, `totient`/`mobius`/`divcount`/`divsum` (exact
  Pollard-rho factorisation), `fib` (exact to fib(78), then
  overflow rather than a rounded value), `primepi` (Lehmer
  prime counting, capped at 1e9 so it cannot freeze the
  window), `powmod`/`modinv`. All refuse non-integer or
  past-exact-range arguments instead of answering about a
  rounded neighbour.
- Units: Length (incl. parsec/nanometre), Mass (incl. long
  ton/grain), Temperature (affine, incl. Rankine; the library
  also converts temperature *differences* scale-only), Area,
  Volume (incl. US quart, imperial pint/fl oz), Speed (incl.
  Mach at sea level), Data (incl. kbit/Tbit/EB/PiB), Time,
  Energy, Pressure (incl. hPa/mbar), Power, Force, Angle,
  Frequency (Hz, kHz, MHz, GHz, THz, rpm), Fuel economy
  (reciprocal), Torque, Acceleration, Density, Data rate,
  Voltage, Current, Resistance, Capacitance. The library
  converter also parses typed quantities (`1.5 km`, `72°F`,
  `.5 km`, `1,500 m`, `5 feet`, `5'10"`) with US spellings,
  plurals and aliases (`kph`, `lbs`, `sq ft`, `cc`); case
  distinguishes `kn` (knot) from `kN` (kilonewton), while
  other symbols match case-insensitively (`mb` is megabyte,
  megabit is `Mbit`). Temperatures below absolute zero,
  non-positive fuel economy, and results that overflow the
  finite range are refused rather than shown as negative
  Kelvin or infinity.
- Programmer: HEX/DEC/OCT/BIN, 8/16/32/64-bit words with
  two's-complement DEC display, AND/OR/XOR/NOT, logical and
  arithmetic shifts (shift counts never wrap: shifting by at
  least the word width shifts everything out / sign-fills),
  ROL/ROR, NAND/NOR/XNOR, byte swap, and a 64-bit grid you
  can click to toggle bits in the word.
- Graphing: up to 4 functions `y1`..`y4` in x (radians,
  implicit multiplication, presets, zoom), each in its own
  theme-aware colour. Click a legend chip to select/edit that
  slot (typing, presets, Clear, trace readout and analysis
  follow the selection), click its swatch to show/hide it,
  `x` removes it, and `+ Add function` adds a slot. Visible
  pairs get numerically computed intersections (markers plus
  a list), including tangential touches where curves kiss
  without crossing; asymptotes break curves instead of
  drawing through them, steep continuous stretches are
  adaptively subdivided rather than broken, and sampling /
  table sizes are capped. Roots reject jump discontinuities
  (a function zero across the range reports none), extrema
  reject poles, the derivative readout refuses kinks and
  jumps instead of inventing a slope, and integrals use a
  magnitude-scaled tolerance with an evaluation budget. Graph functions, visibility, selection and range
  persist in the store file alongside history/memory.
- Date & Stats: Gregorian date difference/breakdown,
  business days (Mon-Fri, no holiday calendar), ISO week and
  day-of-year, add-days (library: add-months/years with
  month-end clamping), fixed-rate loan payment (library:
  amortisation schedule, NPV, IRR, effective annual rate),
  and dataset statistics (mean, median, mode, quartiles,
  population/sample stdev, P10/P90/P99 percentiles, 10%
  trimmed mean, median absolute deviation, standard error of
  the mean, Spearman rank correlation vs index, skewness /
  excess kurtosis, harmonic mean and root mean square; the
  analysis library also has weighted mean, covariance,
  histogram, Tukey outliers incl. zero-IQR, normal
  PDF/CDF/inverse, binomial/Poisson/geometric/
  negative-binomial/hypergeometric/exponential/lognormal/
  Weibull helpers, Student-t/chi-square/F inference, one-way
  ANOVA, and a cancellation-safe quadratic solver that
  reports complex roots as a conjugate pair).
  Regression correlation is `n/a (constant)` for constant
  data, never a fake 0.
- Input honesty: paste and assistive-tech text setting are
  bounded (500-char expression, 120-char graph, 400-char
  dataset, 18-char unit value) and refused whole when over
  the cap or invalid — never silently truncated or
  character-stripped into a different number (exponent
  notation such as `1e3` is parsed as written). Dropped
  unsupported expression characters are announced in the
  status line, as are evaluate/copy/memory outcomes and
  save failures. A store file that exists but cannot be
  loaded disables saving for the run instead of being
  overwritten.

## Honest limits

- Factorial uses the gamma function for non-integers
  (Lanczos approximation); negative integers are poles and
  error.
- Intersections are numeric: sign changes of the difference
  on a 1000-cell grid refined by bisection (x tolerance about
  1e-11 relative), with magnitude/continuity guards that
  reject asymptote and jump-discontinuity sign changes.
  Tangential touches (e.g. `x^2` vs `0`) are found as
  same-sign local minima of the absolute difference,
  ternary/derivative refined and reported only when the refined
  difference is at most 1e-9 and at most 1e-7 of the
  neighbouring magnitude, so near misses such as
  `x^2 + 1e-6` are not reported. Coincident functions are
  not listed as points, crossings/touches narrower than a
  grid cell can be missed, and a touch at a range endpoint
  is only found when exact there.
- No currency conversion: live exchange rates need a network
  service, and invented rates would be dishonest.
- The agent API is a library facade with permissions,
  confirmation and audit, exposed on the suite agent bus as
  `calculator.*` verbs (reads incl. content-free `health`;
  `clear_history`/`set_memory` confirmation-gated); it is not
  itself a network endpoint.
- Accessibility is wired and audit-tested (every tab
  publishes named controls with no semantics errors) but has
  not been verified with a real screen reader. Every status
  change is announced once as a live region (assertive for
  errors/refusals, polite otherwise) through the shared
  suite surface; draining those announcements to AT-SPI is
  shared-platform work (see PR cross-lane note).

## Core (`src/lib.rs`)

- `engine` — tokenizer + recursive-descent evaluator:
  precedence, right-associative power, implicit
  multiplication, percent-vs-modulo disambiguation, trig in
  DEG/RAD, single- and multi-argument functions (comma
  separator vs thousands grouping resolved by call context),
  typed domain/arity errors (never NaN leaks), display
  formatting with ~12 significant digits.
- `calc` — keypad state machine: token-wise editing, live
  preview, history tape (capped), memory register.
- `convert` — unit categories (linear, affine temperature,
  reciprocal fuel economy), typed-quantity parsing with
  aliases/plurals/compound feet-inches, readable-unit
  selection, and programmer integer math.
- `analysis` — dataset statistics, linear regression, date
  arithmetic, loan/compound-growth maths.
- `strings` — UI message catalog (en/es/fr/de complete for
  tabs, headings, status and spoken key names; `--locale`
  (`--lang` alias; unsupported explicit tags exit 2),
  `CRABBY_CALCULATOR_LANG`/`CRABBY_LOCALE`/`LC_ALL`/`LANG`
  env selection stays lenient).
  Expressions, unit symbols and numbers stay canonical ASCII
  in every language so copied results parse identically.
- `graph` — discontinuity-aware sampling, roots (sign-change
  and tangential)/extrema,
  derivative (kink refusal is relative, scaled kinks too),
  integral (adaptive Simpson plus tanh-sinh for convergent
  endpoint singularities like `1/sqrt(x)`; divergent refused),
  and multi-function state
  (`GraphState`, max 4) with pairwise intersection solving.
- `persist` — strict line store: history, memory, angle,
  graph functions and GUI session state (tab, theme,
  language, unit/programmer/stats/date/loan inputs; additive
  v1 `ui-*` records — an older build refuses such a store
  wholesale with saving off rather than clobbering it).
  Persistence is on by default in the per-OS config dir
  (`~/.config/crabby-calculator/store.txt` and equivalents);
  `--store` relocates, `CRABBY_CALCULATOR_STORE=off`
  disables, demo/render never write. Atomic save via a unique
  `create_new` 0600 temp file on Unix (a planted temp
  symlink is never followed); non-regular store files
  (FIFO/device/dir) are refused on load. Loads are size-capped (256 KiB,
  enforced while reading), duplicate or trailing-junk
  singleton records fail the whole load with state untouched,
  and serializing never writes a store the loader would
  refuse: history expressions are sanitized on save (no
  record injection), non-finite/empty/overlong history
  entries are skipped, history keeps the newest 200, graph
  expressions truncate at 120 chars, and graph
  selection/range clamp to loadable values. BOM, CRLF, blank
  lines, any record order and pre-graph stores still load; a
  future store version is refused by name.
- `numeric` — exact/bounded numerics (Leap-4/5): interval
  arithmetic, exact rationals, complex arithmetic, matrices
  (solve/inverse/rank/condition, QR, Cholesky, least squares
  with rank refusal, symmetric Jacobi eigenvalues),
  polynomial arithmetic and derivative-isolation real roots
  (double roots once, near misses not reported),
  interpolation (Newton, barycentric, natural cubic spline
  that refuses to extrapolate), golden/Brent optimisation
  (a pole inside the interval is an error, not a huge
  finite "minimum"), and FFT/DFT/convolution with explicit
  length caps.
- `agent` — semantic facade: `evaluate` / `convert` /
  `convert_typed` / `stats` / `graph_roots` /
  `graph_integrate` / `date_diff` / `programmer` / `factor`
  (prime factorisation) / `anova` (`;`-separated groups) /
  `quadratic` / `rational` / `matrix_solve` / `poly_fit` /
  `root_bracket` / `eigenvalues` / `least_squares` /
  `minimize` / `interpolate` /
  `history` / `memory` / `health` (counts/caps/flags,
  no content) reads, `clear_history` / `set_memory`
  control behind permissions + confirmation, bounded audit
  trail (1024 entries, dropped count, caller text sanitised
  and capped). Agent expressions are capped at 4 KiB and a
  recursion depth of 64 counting parenthesis nesting plus
  unary/power/bare-function chains; conversions and the
  memory register refuse non-finite values/results.
- `applied` — Leap-6 applied depth: special functions
  (digamma/trigamma, incomplete beta/gamma, Lambert W both
  real branches, Bessel J/I, zeta, dilog), beta/gamma/Cauchy/
  Laplace/logistic/Pareto/Rayleigh/triangular/Gumbel
  distributions, nonparametric and time-series statistics
  (Kendall tau-b, Mann-Whitney, Wilcoxon, runs, Durbin-Watson,
  autocorrelation, Holt, Theil-Sen, Deming, KS), bond
  price/duration/convexity/yield, XNPV/XIRR, depreciation
  schedules, civil date-time with day-count conventions and
  business-day rolls, geometry/geodesy, CRT/discrete-log/
  checksums (Luhn/ISBN/CRC)/Roman/number-words, and solvers
  (cubic roots, secant/Ridder/fixed-point, adaptive Simpson,
  Gauss-Legendre, Romberg, RK4 ODE, 2-D Newton, power
  iteration, Markov steady state, linear recurrences). The
  engine gains `digamma`/`psi`/`trigamma`/`lambertw`/
  `besselj0`/`besselj1`/`besseli0`/`besseli1`/`zeta`/`dilog`/
  `harmonic`, `beta`/`ibeta`/`gammainc`/`roundto`/
  `pctchange`/`lerp`, variadic `variance`/`stdev` (population)/
  `mode`/`range`/`geomean`/`harmmean`/`rms`, and constants
  `catalan`/`apery`. Units gain charge/magnetic/inductance/
  conductance/luminous-intensity/radiation categories,
  compound dimensional conversion (`kg*m/s^2` to `N`, refusing
  `m` to `s`), and dB/dBm/pH log scales. Agent verbs gain
  read-gated `bond` / `convert_compound` / `cubic` /
  `checksum` / `date_add`.
- `leap8` — Leap-8 depth: Black–Scholes option pricing
  with Greeks, implied volatility (refusing prices outside
  the no-arbitrage band), Cox–Ross–Rubinstein binomial
  trees (European/American), weighted-graph algorithms
  (Dijkstra/Bellman–Ford/Kruskal/Prim/topological/BFS/DFS/
  components/Floyd–Warshall), computational geometry
  (convex hull, point-in-polygon with boundary answer,
  segment intersection, cubic Bézier, closest pair),
  coding helpers (canonical Huffman, RLE, strict
  LEB128/zigzag/base64, FNV/Adler/Fletcher), deterministic
  u64 Miller–Rabin primality with prime-gap/twin/Goldbach
  scans, a seeded SplitMix64/xoshiro256** RNG with Monte
  Carlo estimators (standard error returned), boolean
  truth tables, and GF(2^8) arithmetic. Agent verbs gain
  read-gated `option_price` / `next_prime` /
  `boolean_table` / `hull_area`.
- `leap9` — Leap-9 depth: exact rational symbolic
  polynomials (division/gcd/composition/Taylor shift/
  rational-root factorisation/resultant), multivariate
  optimisation (Nelder–Mead, gradient and coordinate
  descent), ODE systems (RK4, adaptive Dormand–Prince RK45,
  shooting boundary-value solver), signal processing
  (window functions, Goertzel/magnitude spectrum/FIR and
  biquad filters/Savitzky–Golay/resampling), information
  theory (entropy/KL/JS/mutual information) and conjugate
  Bayesian posteriors (Beta-Binomial with credible interval,
  Normal-Normal, Gamma-Poisson), regression depth (ridge,
  logistic, Huber-robust, k-NN, classification metrics,
  ROC AUC), SI dimensional analysis with a dimension-checked
  `Quantity`, and Kalman/alpha–beta trackers with PCA and
  singular values. Agent verbs gain read-gated
  `ratpoly_roots` / `spectral_peak` / `entropy` /
  `units_compatible`.
- `leap10`–`leap23` — further library depth, each module
  header stating its scope, caps and honest limits: graph/
  Markov/queueing/continued-fraction/amortisation depth (10);
  survival, game theory, iterative linear algebra, control,
  error-correcting codes, Chebyshev/Padé approximation (11);
  arbitrary-precision integers, PDE finite differences, HMMs,
  seeded global optimisation, time-series depth (12);
  arbitrary-precision decimals, symbolic calculus, LU/SVD,
  matrix exponential, stiff ODEs (13); binary big-floats,
  reverse-mode autodiff, exact polynomial root isolation,
  Pollard/ECM factorisation with Pratt certificates,
  Gauss-Kronrod/tanh-sinh quadrature, yield curves and VaR
  (14); affine arithmetic, elliptic curves, LLL lattices,
  Walsh-Hadamard/NTT/Haar/DCT transforms, MCMC, proximal
  convex optimisation (15); complex polynomial roots,
  two-phase simplex LP, B-splines, particle filters, Gaussian
  processes, quasi-Monte Carlo (16); multivariate Kalman/RTS,
  MDPs, Gaussian-mixture EM and k-means, SAT/MaxSAT/DIMACS,
  persistent homology (17); spectral methods, BFGS/L-BFGS/
  Levenberg-Marquardt/Powell, Delaunay/Voronoi geometry,
  copulas and extreme-value fits, SDE schemes (18); exact
  network flows, A*/Johnson/Yen paths, Airy/Fresnel/elliptic/
  Hurwitz special functions, interior-point LP and NNLS,
  exact combinatorics and scheduling (19); orthogonal
  polynomials and Gauss rules, Krylov/GMRES/QR eigenvalues,
  stable matching and voting/apportionment, automata and a
  regex engine, quantum statevectors, orbital mechanics
  (20); Gröbner bases, GF(2^m)/BCH codes, MILP and knapsack
  branch-and-bound, string algorithms, permutation groups,
  SHA-256/HMAC/HKDF/PBKDF2/Shamir/Merkle (21); tree
  ensembles, LQR/pole placement, exotic/rates/credit finance,
  epidemic and inventory models, grayscale image processing,
  IIR filter design and Welch PSD (22); structural/fluid/
  heat/thermo/psychrometric/electrical/RF engineering,
  naive Bayes/DBSCAN/hierarchical/LDA/QDA/MLP/SVM, and
  PCHIP/IDW/RBF/kriging interpolation (23).
- Agent/engine wiring for Leap-17..23: the agent facade has
  read-gated, audited verbs for SAT solving/counting,
  k-means, persistence Betti numbers, Clenshaw-Curtis
  integration, bivariate normal CDF, polygon triangulation,
  named special functions, NNLS, bin packing, regex
  match/search, apportionment, Gauss-Legendre rules, Kepler,
  SHA-256, suffix arrays, permutation sign/order, exact
  knapsack, EOQ, newsvendor, SIR final size, Welch PSD peak,
  PCHIP, Mohr's circle, dew point and Colebrook friction —
  and `actions()` advertises every verb, including the older
  `modular`/`string_metric`/`coin_change`. Typed-text inputs
  are length-capped, non-finite entries and trailing
  separators are refused, capped/inexact results say so
  (`sat_count` exact flag, bin-packing exact optimum only
  within its cap), and audit entries carry input lengths
  only. The expression engine (typing/paste, graphing,
  agent `evaluate`) also gains `airyai`/`airybi` (+primes),
  `fresnelc`/`fresnels`, `expinte1`, `si`, `ci`, `dawson`,
  `eta`, `ellipk`/`ellipe`, and multi-argument
  `hurwitzzeta(s,a)`, `legendrep(n,x)`, `hermite(n,x)`,
  `laguerre(n,x)`, `bvncdf(h,k,rho)`, `kepler(m,e)` — all
  typed domain errors outside their documented domains,
  never extrapolated or rounded-degree answers.
- `png` — dependency-free PNG writer for screenshot QA.

## Tests

```sh
cargo test --manifest-path crates/crabby-calculator/Cargo.toml
```
