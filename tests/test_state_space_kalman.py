"""Dependency-free tests for the 2-state state-space Kalman filter."""

from __future__ import annotations

import math
import unittest

from engines.StateSpaceKalman import (
    DrowsinessStateSpaceFilter,
    StateSpaceKalmanFilter,
    build_drowsiness_filter,
    inverse,
    matmul,
)


class TestGenericKalman(unittest.TestCase):
    def test_scalar_one_step_matches_hand_calculation(self) -> None:
        kf = StateSpaceKalmanFilter(
            A=[[1.0]],
            C=[[1.0]],
            Q=[[0.5]],
            R=[[2.0]],
            x0=[10.0],
            P0=[[1.0]],
        )
        # Predict: P = 1 + 0.5 = 1.5; K = 1.5 / (1.5 + 2) = 0.428571...
        estimate = kf.step([20.0])[0]
        self.assertAlmostEqual(estimate, 10.0 + 10.0 * (1.5 / 3.5), places=6)
        self.assertAlmostEqual(kf.gain[0][0], 1.5 / 3.5, places=6)

    def test_control_input_moves_state(self) -> None:
        kf = StateSpaceKalmanFilter(
            A=[[1.0, 0.1], [0.0, 1.0]],
            B=[[0.005], [0.1]],
            C=[[1.0, 0.0]],
            Q=[[0.0, 0.0], [0.0, 0.0]],
            R=[[1e-9]],
            x0=[0.0, 0.0],
        )
        state = kf.predict(u=2.0)
        self.assertAlmostEqual(state[0], 0.01, places=9)
        self.assertAlmostEqual(state[1], 0.2, places=9)

    def test_mimo_measurement_update(self) -> None:
        kf = StateSpaceKalmanFilter(
            A=[[1.0, 0.0], [0.0, 1.0]],
            C=[[1.0, 0.0], [0.0, 1.0]],
            Q=[[1e-4, 0.0], [0.0, 1e-4]],
            R=[[1e-3, 0.0], [0.0, 1e-3]],
            x0=[0.0, 0.0],
        )
        for _ in range(30):
            state = kf.step([10.0, 2.0])
        self.assertAlmostEqual(state[0], 10.0, places=2)
        self.assertAlmostEqual(state[1], 2.0, places=2)

    def test_reset_with_estimate_clears_velocity(self) -> None:
        kf = build_drowsiness_filter(initial_estimate=0.0)
        kf.update(80.0, dt=1.0 / 30.0)
        kf.reset(estimate=42.0)
        self.assertEqual(kf.state[0], 42.0)
        self.assertEqual(kf.state[1], 0.0)

    def test_invalid_shapes_raise(self) -> None:
        with self.assertRaises(ValueError):
            StateSpaceKalmanFilter(A=[[1.0, 0.0]], C=[[1.0, 0.0]])
        with self.assertRaises(ValueError):
            StateSpaceKalmanFilter(A=[[1.0]], C=[[1.0, 0.0]])

    def test_singular_innovation_covariance_raises(self) -> None:
        kf = StateSpaceKalmanFilter(
            A=[[1.0]],
            C=[[1.0]],
            Q=[[0.0]],
            R=[[0.0]],
            x0=[1.0],
            P0=[[0.0]],
        )
        with self.assertRaises(ValueError):
            kf.update([2.0])

    def test_joseph_covariance_stays_positive(self) -> None:
        kf = build_drowsiness_filter()
        for i in range(200):
            kf.update(50.0 + math.sin(i / 5.0) * 10.0, dt=1.0 / 30.0)
            self.assertGreater(kf.covariance[0][0], 0.0)
            self.assertGreater(kf.covariance[1][1], 0.0)

    def test_inverse_round_trip(self) -> None:
        matrix = [[4.0, 7.0], [2.0, 6.0]]
        product = matmul(matrix, inverse(matrix))
        self.assertAlmostEqual(product[0][0], 1.0, places=9)
        self.assertAlmostEqual(product[0][1], 0.0, places=9)
        self.assertAlmostEqual(product[1][0], 0.0, places=9)
        self.assertAlmostEqual(product[1][1], 1.0, places=9)


class TestDrowsinessStateSpace(unittest.TestCase):
    def test_tracks_constant_velocity_ramp(self) -> None:
        kf = build_drowsiness_filter(nominal_dt=0.1)
        final = 0.0
        for step in range(80):
            true_score = 10.0 + step  # +1 per 0.1 s => 10 units/s
            final = kf.update(true_score, dt=0.1)
        self.assertLess(abs(final - (10.0 + 79)), 2.0)
        self.assertGreater(kf.velocity, 5.0)

    def test_variable_dt_updates_model_matrices(self) -> None:
        kf = build_drowsiness_filter(
            process_noise=0.3,
            velocity_noise=0.05,
            nominal_dt=1.0 / 30.0,
        )
        kf.update(50.0, dt=0.1)
        self.assertAlmostEqual(kf.filter.A[0][1], 0.1, places=9)
        self.assertAlmostEqual(kf.filter.Q[0][0], 0.3 * 3.0, places=9)
        self.assertAlmostEqual(kf.filter.Q[1][1], 0.05 * 3.0, places=9)

    def test_dt_is_clamped(self) -> None:
        kf = build_drowsiness_filter(nominal_dt=1.0 / 30.0)
        kf.update(50.0, dt=10.0)
        self.assertLessEqual(kf.dt, 1.0 / 5.0)
        kf.update(50.0, dt=1e-9)
        self.assertGreaterEqual(kf.dt, 1.0 / 120.0)

    def test_output_is_finite_for_noisy_input(self) -> None:
        kf = build_drowsiness_filter()
        values = [0.0, 100.0, 25.0, 90.0, -10.0, 60.0, 30.0, 110.0]
        estimates = []
        for i, value in enumerate(values * 10):
            estimates.append(kf.update(value, dt=1.0 / (7.5 + (i % 3))))
        self.assertTrue(all(math.isfinite(v) for v in estimates))
        self.assertTrue(all(0.0 <= v <= 120.0 for v in estimates))

    def test_reset_after_recovery_estimate(self) -> None:
        kf: DrowsinessStateSpaceFilter = build_drowsiness_filter()
        for _ in range(20):
            kf.update(80.0, dt=1.0 / 30.0)
        kf.reset(estimate=25.0)
        self.assertEqual(kf.state, [25.0, 0.0])
        self.assertEqual(kf.dt, kf.nominal_dt)


if __name__ == "__main__":
    unittest.main()
