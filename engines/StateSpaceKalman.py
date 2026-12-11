"""Full linear state-space Kalman filter and HELIX drowsiness model.

Implements the standard linear Gaussian state-space system::

    x_k = A @ x_{k-1} + B @ u_{k-1} + w_k      w ~ N(0, Q)
    z_k = C @ x_k     + D @ u_k     + v_k      v ~ N(0, R)

``StateSpaceKalmanFilter`` supports any state dimension ``n``, measurement
dimension ``m`` and control-input dimension ``p``.  It is intentionally
dependency-free (pure Python) so it can be tested and reused on a bare
interpreter.

``DrowsinessStateSpaceFilter`` is the 2-state constant-velocity model used by
HELIX::

    x = [drowsiness_score, drowsiness_velocity]
    A = [[1, dt], [0, 1]]
    C = [[1, 0]]          # only the score is measured
    Q = diag(q_score, q_velocity)
    R = [[measurement_noise]]

The previous scalar filter remains available as a fallback in the application.
"""

from __future__ import annotations

from typing import Iterable, List, Optional, Sequence

Matrix = List[List[float]]
Vector = List[float]


# ── Small matrix helpers (pure Python) ─────────────────────────────────────
def zeros(rows: int, cols: int) -> Matrix:
    return [[0.0] * cols for _ in range(rows)]


def eye(size: int) -> Matrix:
    out = zeros(size, size)
    for i in range(size):
        out[i][i] = 1.0
    return out


def transpose(matrix: Matrix) -> Matrix:
    if not matrix:
        return []
    return [list(row) for row in zip(*matrix)]


def matmul(left: Matrix, right: Matrix) -> Matrix:
    if not left or not right:
        return []
    if len(left[0]) != len(right):
        raise ValueError(
            f"matmul shape mismatch: {len(left)}x{len(left[0])} @ "
            f"{len(right)}x{len(right[0])}"
        )
    out = zeros(len(left), len(right[0]))
    for i in range(len(left)):
        for k in range(len(right)):
            a = left[i][k]
            if a == 0.0:
                continue
            for j in range(len(right[0])):
                out[i][j] += a * right[k][j]
    return out


def matvec(matrix: Matrix, vector: Vector) -> Vector:
    if not matrix:
        return []
    if len(matrix[0]) != len(vector):
        raise ValueError(
            f"matvec shape mismatch: {len(matrix)}x{len(matrix[0])} @ "
            f"{len(vector)}"
        )
    return [
        sum(row[j] * vector[j] for j in range(len(vector)))
        for row in matrix
    ]


def matadd(left: Matrix, right: Matrix) -> Matrix:
    return [
        [left[i][j] + right[i][j] for j in range(len(left[0]))]
        for i in range(len(left))
    ]


def matsub(left: Matrix, right: Matrix) -> Matrix:
    return [
        [left[i][j] - right[i][j] for j in range(len(left[0]))]
        for i in range(len(left))
    ]


def matscale(matrix: Matrix, factor: float) -> Matrix:
    return [[value * factor for value in row] for row in matrix]


def inverse(matrix: Matrix) -> Matrix:
    """Gauss-Jordan inverse with partial pivoting for small dense matrices."""
    n = len(matrix)
    if n == 0 or any(len(row) != n for row in matrix):
        raise ValueError("inverse requires a square matrix")

    augmented = [
        [float(value) for value in matrix[i]] + eye(n)[i]
        for i in range(n)
    ]

    for col in range(n):
        pivot = max(range(col, n), key=lambda r: abs(augmented[r][col]))
        if abs(augmented[pivot][col]) < 1e-12:
            raise ValueError("matrix is singular or near-singular")
        if pivot != col:
            augmented[col], augmented[pivot] = augmented[pivot], augmented[col]

        pivot_value = augmented[col][col]
        augmented[col] = [value / pivot_value for value in augmented[col]]

        for row in range(n):
            if row == col:
                continue
            factor = augmented[row][col]
            if factor == 0.0:
                continue
            augmented[row] = [
                augmented[row][j] - factor * augmented[col][j]
                for j in range(2 * n)
            ]

    return [row[n:] for row in augmented]


def _vector(value: Iterable[float], expected: Optional[int], name: str) -> Vector:
    if isinstance(value, (int, float)):
        if expected not in (None, 1):
            raise ValueError(f"{name} must have {expected} elements")
        return [float(value)]
    out = [float(item) for item in value]
    if expected is not None and len(out) != expected:
        raise ValueError(f"{name} must have {expected} elements, got {len(out)}")
    return out


def _matrix(value: Sequence[Sequence[float]], name: str) -> Matrix:
    out = [[float(item) for item in row] for row in value]
    if not out or any(not row for row in out):
        raise ValueError(f"{name} must be a non-empty matrix")
    width = len(out[0])
    if any(len(row) != width for row in out):
        raise ValueError(f"{name} must be rectangular")
    return out


class StateSpaceKalmanFilter:
    """Generic linear Kalman filter for the state-space model above.

    Parameters
    ----------
    A : n x n state-transition matrix
    B : n x p control-input matrix (default: zeros(n, 1))
    C : m x n observation matrix
    D : m x p feedthrough matrix (default: zeros(m, p))
    Q : n x n process-noise covariance (default: I)
    R : m x m measurement-noise covariance (default: I)
    x0 : initial state (default: zeros(n))
    P0 : initial state covariance (default: I)
    """

    def __init__(
        self,
        A: Sequence[Sequence[float]],
        C: Sequence[Sequence[float]],
        B: Optional[Sequence[Sequence[float]]] = None,
        D: Optional[Sequence[Sequence[float]]] = None,
        Q: Optional[Sequence[Sequence[float]]] = None,
        R: Optional[Sequence[Sequence[float]]] = None,
        x0: Optional[Sequence[float]] = None,
        P0: Optional[Sequence[Sequence[float]]] = None,
    ) -> None:
        self.A = _matrix(A, "A")
        self.n = len(self.A)
        if any(len(row) != self.n for row in self.A):
            raise ValueError("A must be square")

        self.C = _matrix(C, "C")
        self.m = len(self.C)
        if any(len(row) != self.n for row in self.C):
            raise ValueError(f"C must be {self.m} x {self.n}")

        if B is None:
            self.B = zeros(self.n, 1)
        else:
            self.B = _matrix(B, "B")
            if len(self.B) != self.n:
                raise ValueError(f"B must be {self.n} x p")
        self.p = len(self.B[0])

        if D is None:
            self.D = zeros(self.m, self.p)
        else:
            self.D = _matrix(D, "D")
            if len(self.D) != self.m or any(len(row) != self.p for row in self.D):
                raise ValueError(f"D must be {self.m} x {self.p}")

        self.Q = eye(self.n) if Q is None else _matrix(Q, "Q")
        if len(self.Q) != self.n or any(len(row) != self.n for row in self.Q):
            raise ValueError(f"Q must be {self.n} x {self.n}")

        self.R = eye(self.m) if R is None else _matrix(R, "R")
        if len(self.R) != self.m or any(len(row) != self.m for row in self.R):
            raise ValueError(f"R must be {self.m} x {self.m}")

        self._initial_covariance = eye(self.n)
        self.reset(x=x0, P=P0)

        self.gain: Matrix = zeros(self.n, self.m)
        self.last_innovation: Vector = [0.0] * self.m
        self._last_u: Vector = [0.0] * self.p

    # ── State management ───────────────────────────────────────────────────
    def reset(
        self,
        estimate: Optional[float] = None,
        x: Optional[Sequence[float]] = None,
        P: Optional[Sequence[Sequence[float]]] = None,
    ) -> None:
        """Reset the state/covariance.

        ``estimate`` is a convenience for the first state (used by the
        application on recovery); remaining states are zeroed.
        """
        if x is not None:
            self.x = _vector(x, self.n, "x")
        elif estimate is not None:
            self.x = [float(estimate)] + [0.0] * (self.n - 1)
        else:
            self.x = [0.0] * self.n

        if P is not None:
            self.P = _matrix(P, "P")
            if len(self.P) != self.n or any(len(row) != self.n for row in self.P):
                raise ValueError(f"P must be {self.n} x {self.n}")
        else:
            self.P = [row[:] for row in self._initial_covariance]

        self.gain = zeros(self.n, self.m)
        self.last_innovation = [0.0] * self.m
        self._last_u = [0.0] * self.p

    # ── Kalman recursion ───────────────────────────────────────────────────
    def predict(
        self,
        u: Optional[Iterable[float]] = None,
        A: Optional[Sequence[Sequence[float]]] = None,
        B: Optional[Sequence[Sequence[float]]] = None,
        Q: Optional[Sequence[Sequence[float]]] = None,
    ) -> Vector:
        """Time update: x⁻ = A x + B u, P⁻ = A P Aᵀ + Q."""
        A_eff = self.A if A is None else _matrix(A, "A")
        B_eff = self.B if B is None else _matrix(B, "B")
        Q_eff = self.Q if Q is None else _matrix(Q, "Q")

        if len(A_eff) != self.n or any(len(row) != self.n for row in A_eff):
            raise ValueError(f"A must be {self.n} x {self.n}")
        if len(B_eff) != self.n or len(B_eff[0]) != self.p:
            raise ValueError(f"B must be {self.n} x {self.p}")
        if len(Q_eff) != self.n or any(len(row) != self.n for row in Q_eff):
            raise ValueError(f"Q must be {self.n} x {self.n}")

        u_vec = [0.0] * self.p if u is None else _vector(u, self.p, "u")

        self.x = [
            predicted + control
            for predicted, control in zip(
                matvec(A_eff, self.x),
                matvec(B_eff, u_vec),
            )
        ]
        self.P = matadd(
            matmul(matmul(A_eff, self.P), transpose(A_eff)),
            Q_eff,
        )
        self._last_u = u_vec
        return list(self.x)

    def update(
        self,
        z: Iterable[float],
        C: Optional[Sequence[Sequence[float]]] = None,
        D: Optional[Sequence[Sequence[float]]] = None,
        R: Optional[Sequence[Sequence[float]]] = None,
    ) -> Vector:
        """Measurement update using the Joseph covariance form."""
        C_eff = self.C if C is None else _matrix(C, "C")
        D_eff = self.D if D is None else _matrix(D, "D")
        R_eff = self.R if R is None else _matrix(R, "R")

        if len(C_eff) != self.m or any(len(row) != self.n for row in C_eff):
            raise ValueError(f"C must be {self.m} x {self.n}")
        if len(D_eff) != self.m or any(len(row) != self.p for row in D_eff):
            raise ValueError(f"D must be {self.m} x {self.p}")
        if len(R_eff) != self.m or any(len(row) != self.m for row in R_eff):
            raise ValueError(f"R must be {self.m} x {self.m}")

        z_vec = _vector(z, self.m, "z")
        innovation = [
            measured - predicted - feedthrough
            for measured, predicted, feedthrough in zip(
                z_vec,
                matvec(C_eff, self.x),
                matvec(D_eff, self._last_u),
            )
        ]
        self.last_innovation = innovation

        # S = C P Cᵀ + R
        S = matadd(
            matmul(matmul(C_eff, self.P), transpose(C_eff)),
            R_eff,
        )
        S_inv = inverse(S)

        # K = P Cᵀ S⁻¹
        self.gain = matmul(
            matmul(self.P, transpose(C_eff)),
            S_inv,
        )

        # x = x + K y
        correction = matvec(self.gain, innovation)
        self.x = [value + delta for value, delta in zip(self.x, correction)]

        # Joseph form: P = (I-KC) P (I-KC)ᵀ + K R Kᵀ
        n = self.n
        identity = eye(n)
        i_minus_kc = matsub(identity, matmul(self.gain, C_eff))
        self.P = matadd(
            matmul(matmul(i_minus_kc, self.P), transpose(i_minus_kc)),
            matmul(matmul(self.gain, R_eff), transpose(self.gain)),
        )
        return list(self.x)

    def step(
        self,
        z: Iterable[float],
        u: Optional[Iterable[float]] = None,
        A: Optional[Sequence[Sequence[float]]] = None,
        B: Optional[Sequence[Sequence[float]]] = None,
        Q: Optional[Sequence[Sequence[float]]] = None,
        C: Optional[Sequence[Sequence[float]]] = None,
        D: Optional[Sequence[Sequence[float]]] = None,
        R: Optional[Sequence[Sequence[float]]] = None,
    ) -> Vector:
        """One predict + update cycle (with optional time-varying matrices)."""
        self.predict(u=u, A=A, B=B, Q=Q)
        return self.update(z, C=C, D=D, R=R)

    @property
    def estimate(self) -> float:
        return float(self.x[0])

    @property
    def state(self) -> Vector:
        return list(self.x)

    @property
    def covariance(self) -> Matrix:
        return [row[:] for row in self.P]


class DrowsinessStateSpaceFilter:
    """2-state constant-velocity state-space filter with variable ``dt``.

    The model is time-varying because the pipeline runs at whatever FPS the
    camera delivers (7.5-60 fps).  ``A`` and ``Q`` are rebuilt for each step::

        A(dt) = [[1, dt], [0, 1]]
        Q(dt) = diag(q_score, q_velocity) * (dt / nominal_dt)
    """

    def __init__(
        self,
        process_noise: float = 0.30,
        measurement_noise: float = 11.0,
        velocity_noise: float = 0.05,
        nominal_dt: float = 1.0 / 30.0,
        initial_estimate: float = 0.0,
        min_dt: float = 1.0 / 120.0,
        max_dt: float = 1.0 / 5.0,
    ) -> None:
        self.process_noise = max(1e-9, float(process_noise))
        self.measurement_noise = max(1e-9, float(measurement_noise))
        self.velocity_noise = max(1e-9, float(velocity_noise))
        self.nominal_dt = max(1e-6, float(nominal_dt))
        self.min_dt = max(1e-6, float(min_dt))
        self.max_dt = max(self.min_dt, float(max_dt))

        self.filter = StateSpaceKalmanFilter(
            A=[[1.0, self.nominal_dt], [0.0, 1.0]],
            B=[[0.0], [0.0]],
            C=[[1.0, 0.0]],
            D=[[0.0]],
            Q=[[self.process_noise, 0.0], [0.0, self.velocity_noise]],
            R=[[self.measurement_noise]],
            x0=[float(initial_estimate), 0.0],
            P0=eye(2),
        )
        self._dt = self.nominal_dt

    def _configure(self, dt: Optional[float]) -> float:
        if dt is None:
            dt = self.nominal_dt
        dt = min(max(float(dt), self.min_dt), self.max_dt)
        scale = dt / self.nominal_dt
        self._dt = dt
        self.filter.A = [[1.0, dt], [0.0, 1.0]]
        self.filter.Q = [
            [self.process_noise * scale, 0.0],
            [0.0, self.velocity_noise * scale],
        ]
        return dt

    def update(self, score: float, dt: Optional[float] = None) -> float:
        self._configure(dt)
        self.filter.step([float(score)])
        return self.filter.estimate

    def reset(self, estimate: Optional[float] = None) -> None:
        self.filter.reset(estimate=estimate)
        self._dt = self.nominal_dt

    @property
    def velocity(self) -> float:
        return float(self.filter.state[1])

    @property
    def state(self) -> Vector:
        return self.filter.state

    @property
    def covariance(self) -> Matrix:
        return self.filter.covariance

    @property
    def dt(self) -> float:
        return self._dt


def build_drowsiness_filter(
    process_noise: float = 0.30,
    measurement_noise: float = 11.0,
    velocity_noise: float = 0.05,
    nominal_dt: float = 1.0 / 30.0,
    initial_estimate: float = 0.0,
) -> DrowsinessStateSpaceFilter:
    """Factory used by the HELIX ControlProcess."""
    return DrowsinessStateSpaceFilter(
        process_noise=process_noise,
        measurement_noise=measurement_noise,
        velocity_noise=velocity_noise,
        nominal_dt=nominal_dt,
        initial_estimate=initial_estimate,
    )


__all__ = [
    "StateSpaceKalmanFilter",
    "DrowsinessStateSpaceFilter",
    "build_drowsiness_filter",
]
