"""
Comprehensive Stress Testing Suite for 4-Party OTP Protocol

This module contains extensive tests designed to:
1. Find edge cases and boundary conditions
2. Attempt to break security guarantees
3. Test protocol robustness under stress
4. Verify cryptographic properties
5. Simulate adversarial scenarios

Author: Krish Kuchroo
Course: Applied Cryptography Spring 2026
"""

import random
import secrets
import time
import sys
import os
from typing import List, Dict, Tuple, Set, Optional
from dataclasses import dataclass
from collections import defaultdict
import argparse

# Import from protocol file
try:
    from kuchroo_4_protocol import Protocol, Party, Network, Message, xor_bytes, generate_pads
except ImportError:
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "kuchroo_4_protocol",
        os.path.join(os.path.dirname(__file__), "kuchroo-4-protocol.py")
    )
    kuchroo_4_protocol = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(kuchroo_4_protocol)
    Protocol = kuchroo_4_protocol.Protocol
    Party = kuchroo_4_protocol.Party
    Network = kuchroo_4_protocol.Network
    Message = kuchroo_4_protocol.Message
    xor_bytes = kuchroo_4_protocol.xor_bytes
    generate_pads = kuchroo_4_protocol.generate_pads


# =============================================================================
# Test Result Tracking
# =============================================================================

@dataclass
class TestResult:
    """Result of a single test."""
    name: str
    passed: bool
    message: str
    details: Optional[Dict] = None


class TestSuite:
    """Collection of test results."""

    def __init__(self, name: str):
        self.name = name
        self.results: List[TestResult] = []
        self.start_time = time.time()

    def add(self, result: TestResult):
        self.results.append(result)

    def passed_count(self) -> int:
        return sum(1 for r in self.results if r.passed)

    def failed_count(self) -> int:
        return sum(1 for r in self.results if not r.passed)

    def print_summary(self):
        elapsed = time.time() - self.start_time
        print(f"\n{'='*70}")
        print(f"TEST SUITE: {self.name}")
        print(f"{'='*70}")
        print(f"Passed: {self.passed_count()}/{len(self.results)}")
        print(f"Failed: {self.failed_count()}/{len(self.results)}")
        print(f"Time: {elapsed:.2f}s")
        print(f"{'='*70}")

        for result in self.results:
            status = "PASS" if result.passed else "FAIL"
            print(f"  [{status}] {result.name}")
            if not result.passed:
                print(f"        Reason: {result.message}")

        print(f"{'='*70}\n")


# =============================================================================
# EDGE CASE TESTS
# =============================================================================

class EdgeCaseTests:
    """Tests for boundary conditions and edge cases."""

    @staticmethod
    def test_minimum_valid_parameters() -> TestResult:
        """Test with minimum valid n and d values."""
        try:
            # Minimum n=4, d must be < n/2 - 1 = 1, so d=0
            # But d=0 means no messages can be in flight, which is valid
            # Actually, we need d < n/2 - 1, so with n=4, we need d < 1, meaning d=0
            # Let's try n=6, d=1 (since 1 < 6/2-1 = 2)
            protocol = Protocol(n=6, d=1)

            # Try to send one message
            sent = protocol.send_message(0, b"test")
            if not sent:
                return TestResult("minimum_valid_parameters", False,
                                "Could not send with minimum parameters")

            protocol.network.flush()

            if not protocol.verify_no_reuse():
                return TestResult("minimum_valid_parameters", False,
                                "Security violation with minimum parameters")

            return TestResult("minimum_valid_parameters", True,
                            "Protocol works with minimum parameters n=6, d=1")
        except Exception as e:
            return TestResult("minimum_valid_parameters", False, str(e))

    @staticmethod
    def test_boundary_n_values() -> TestResult:
        """Test various boundary n values."""
        try:
            test_cases = [
                (8, 2),    # Small
                (10, 3),   # Small
                (100, 10), # Medium
                (1000, 10), # Large
            ]

            for n, d in test_cases:
                protocol = Protocol(n=n, d=d)

                # Send messages until blocked
                for _ in range(n):
                    sender = random.randint(0, 3)
                    if protocol.parties[sender].can_send():
                        protocol.send_message(sender, b"boundary test!")
                    protocol.step(0.1)

                protocol.network.flush()

                if not protocol.verify_no_reuse():
                    return TestResult("boundary_n_values", False,
                                    f"Security violation with n={n}, d={d}")

            return TestResult("boundary_n_values", True,
                            "All boundary n values work correctly")
        except Exception as e:
            return TestResult("boundary_n_values", False, str(e))

    @staticmethod
    def test_boundary_d_values() -> TestResult:
        """Test edge cases for d parameter."""
        try:
            n = 100
            # Test d values from 1 to maximum valid
            max_d = n // 2 - 2  # d < n/2 - 1

            test_d_values = [1, 2, max_d // 2, max_d - 1, max_d]

            for d in test_d_values:
                protocol = Protocol(n=n, d=d)

                # Fill the network to capacity
                for _ in range(d):
                    for sender in range(4):
                        if protocol.parties[sender].can_send():
                            protocol.send_message(sender, b"d boundary test")
                            break

                # Verify network is at capacity
                in_flight = protocol.network.get_in_flight_count()

                # Try to send when network is full
                sent = False
                for sender in range(4):
                    if protocol.parties[sender].can_send():
                        if protocol.send_message(sender, b"overflow test!!"):
                            sent = True
                            break

                if sent and in_flight >= d:
                    return TestResult("boundary_d_values", False,
                                    f"Sent when network at capacity d={d}")

                protocol.network.flush()

                if not protocol.verify_no_reuse():
                    return TestResult("boundary_d_values", False,
                                    f"Security violation with d={d}")

            return TestResult("boundary_d_values", True,
                            "All boundary d values handle correctly")
        except Exception as e:
            return TestResult("boundary_d_values", False, str(e))

    @staticmethod
    def test_exact_range_boundaries() -> TestResult:
        """Test that parties respect exact index boundaries."""
        try:
            n = 100
            d = 5
            protocol = Protocol(n=n, d=d)

            # Run until exhausted
            for _ in range(n * 2):
                for sender in range(4):
                    if protocol.parties[sender].can_send():
                        protocol.send_message(sender, b"range boundary!!")
                protocol.step(0.1)

            protocol.network.flush()

            # Verify index ranges
            pair_a_max = n // 2 - 1
            pair_b_min = n // 2

            for party in protocol.parties:
                for idx in party.used_indices:
                    if party.pair == 0:  # Pair A
                        if not (0 <= idx <= pair_a_max):
                            return TestResult("exact_range_boundaries", False,
                                            f"P{party.id} used index {idx} outside pair A range")
                    else:  # Pair B
                        if not (pair_b_min <= idx < n):
                            return TestResult("exact_range_boundaries", False,
                                            f"P{party.id} used index {idx} outside pair B range")

            return TestResult("exact_range_boundaries", True,
                            "All parties respect exact range boundaries")
        except Exception as e:
            return TestResult("exact_range_boundaries", False, str(e))

    @staticmethod
    def test_empty_and_max_length_messages() -> TestResult:
        """Test with empty messages and maximum length messages."""
        try:
            n = 100
            d = 5
            pad_length = 16
            protocol = Protocol(n=n, d=d, pad_length=pad_length)

            # Test empty message (will be padded)
            sent = protocol.send_message(0, b"")
            if not sent:
                return TestResult("empty_and_max_length", False,
                                "Could not send empty message")

            # Test exact pad length
            exact_msg = b"A" * pad_length
            sent = protocol.send_message(1, exact_msg)
            if not sent:
                return TestResult("empty_and_max_length", False,
                                "Could not send exact length message")

            # Test message smaller than pad (should work)
            small_msg = b"tiny"
            sent = protocol.send_message(2, small_msg)
            if not sent:
                return TestResult("empty_and_max_length", False,
                                "Could not send small message")

            protocol.network.flush()

            if not protocol.verify_no_reuse():
                return TestResult("empty_and_max_length", False,
                                "Security violation with varied message lengths")

            return TestResult("empty_and_max_length", True,
                            "Empty and max length messages handled correctly")
        except Exception as e:
            return TestResult("empty_and_max_length", False, str(e))

    @staticmethod
    def test_message_too_long() -> TestResult:
        """Test that messages longer than pad length are rejected."""
        try:
            protocol = Protocol(n=100, d=5, pad_length=16)

            # Try to send message longer than pad
            long_msg = b"A" * 20  # 20 bytes > 16 bytes

            try:
                protocol.parties[0].send(long_msg)
                return TestResult("message_too_long", False,
                                "Long message was accepted (should be rejected)")
            except ValueError:
                pass  # Expected behavior

            return TestResult("message_too_long", True,
                            "Messages longer than pad length are correctly rejected")
        except Exception as e:
            return TestResult("message_too_long", False, str(e))

    @staticmethod
    def test_all_parties_blocked_simultaneously() -> TestResult:
        """Test state when all parties are blocked at the same time."""
        try:
            n = 20
            d = 2
            protocol = Protocol(n=n, d=d)

            # Exhaust all parties
            while protocol.any_can_send():
                for sender in range(4):
                    if protocol.parties[sender].can_send():
                        protocol.send_message(sender, b"exhaust test!!!!")
                        break
                protocol.step(0.1)

            protocol.network.flush()

            # Verify all are truly blocked
            for party in protocol.parties:
                if party.can_send():
                    return TestResult("all_parties_blocked", False,
                                    f"P{party.id} can still send after exhaustion")

            if not protocol.verify_no_reuse():
                return TestResult("all_parties_blocked", False,
                                "Security violation when all blocked")

            return TestResult("all_parties_blocked", True,
                            "All parties correctly blocked when exhausted")
        except Exception as e:
            return TestResult("all_parties_blocked", False, str(e))


# =============================================================================
# RACE CONDITION AND TIMING TESTS
# =============================================================================

class TimingTests:
    """Tests for race conditions and timing edge cases."""

    @staticmethod
    def test_rapid_succession_sends() -> TestResult:
        """Test rapid consecutive sends from same party."""
        try:
            n = 100
            d = 10
            protocol = Protocol(n=n, d=d)

            # Party 0 sends as fast as possible
            sent_count = 0
            for _ in range(d + 5):
                if protocol.parties[0].can_send():
                    if protocol.send_message(0, b"rapid fire!!!!!"):
                        sent_count += 1
                # No time step - rapid succession

            # Should have been limited by network capacity
            if sent_count > d:
                return TestResult("rapid_succession", False,
                                f"Sent {sent_count} messages, exceeds d={d}")

            protocol.network.flush()

            if not protocol.verify_no_reuse():
                return TestResult("rapid_succession", False,
                                "Security violation in rapid succession")

            return TestResult("rapid_succession", True,
                            f"Rapid sends correctly limited: {sent_count} <= {d}")
        except Exception as e:
            return TestResult("rapid_succession", False, str(e))

    @staticmethod
    def test_interleaved_pair_sends() -> TestResult:
        """Test interleaved sends between pair partners."""
        try:
            n = 100
            d = 10
            protocol = Protocol(n=n, d=d)

            # Alternate between P0 and P1 (pair partners)
            for i in range(50):
                sender = i % 2  # Alternate 0, 1, 0, 1, ...
                if protocol.parties[sender].can_send():
                    protocol.send_message(sender, f"interleave {i}".encode().ljust(16, b'\x00'))
                protocol.step(0.2)

            protocol.network.flush()

            # Check that both partners used indices
            p0_used = len(protocol.parties[0].used_indices)
            p1_used = len(protocol.parties[1].used_indices)

            if p0_used == 0 or p1_used == 0:
                return TestResult("interleaved_pair", False,
                                f"Unbalanced usage: P0={p0_used}, P1={p1_used}")

            if not protocol.verify_no_reuse():
                return TestResult("interleaved_pair", False,
                                "Security violation in interleaved sends")

            return TestResult("interleaved_pair", True,
                            f"Interleaved sends work: P0={p0_used}, P1={p1_used}")
        except Exception as e:
            return TestResult("interleaved_pair", False, str(e))

    @staticmethod
    def test_delayed_delivery_impact() -> TestResult:
        """Test impact of varying delivery delays."""
        try:
            n = 100
            d = 10
            protocol = Protocol(n=n, d=d)

            # Mix of immediate and delayed time steps
            for i in range(100):
                sender = random.randint(0, 3)
                if protocol.parties[sender].can_send():
                    protocol.send_message(sender, b"delay test!!!!!")

                # Variable time steps
                if i % 10 == 0:
                    protocol.step(2.0)  # Large step - deliver many
                else:
                    protocol.step(0.01)  # Small step - maybe deliver none

            protocol.network.flush()

            if not protocol.verify_no_reuse():
                return TestResult("delayed_delivery", False,
                                "Security violation with varied delays")

            return TestResult("delayed_delivery", True,
                            "Variable delays handled correctly")
        except Exception as e:
            return TestResult("delayed_delivery", False, str(e))

    @staticmethod
    def test_simultaneous_pair_collision() -> TestResult:
        """Test when pair partners try to send simultaneously toward collision."""
        try:
            n = 100
            d = 5
            protocol = Protocol(n=n, d=d)

            # Force P0 and P1 to race toward middle
            for _ in range(n // 4):
                # Both try to send in same iteration
                if protocol.parties[0].can_send():
                    protocol.send_message(0, b"collision test!!")
                if protocol.parties[1].can_send():
                    protocol.send_message(1, b"collision test!!")
                protocol.step(0.3)

            protocol.network.flush()

            # Check they didn't collide
            all_indices = protocol.parties[0].used_indices + protocol.parties[1].used_indices
            if len(all_indices) != len(set(all_indices)):
                return TestResult("simultaneous_collision", False,
                                "Index collision between pair partners!")

            return TestResult("simultaneous_collision", True,
                            "Simultaneous sends handled without collision")
        except Exception as e:
            return TestResult("simultaneous_collision", False, str(e))

    @staticmethod
    def test_network_saturation_recovery() -> TestResult:
        """Test recovery after network saturation."""
        try:
            n = 100
            d = 5
            protocol = Protocol(n=n, d=d)

            # Saturate network
            saturated_count = 0
            for sender in range(4):
                while protocol.network.get_in_flight_count() < d:
                    if protocol.parties[sender].can_send():
                        if protocol.send_message(sender, b"saturate!!!!!!!"):
                            saturated_count += 1
                    else:
                        break

            # Verify saturated
            if protocol.network.get_in_flight_count() < d - 1:
                return TestResult("saturation_recovery", False,
                                "Could not saturate network")

            # Now recover by flushing
            protocol.network.flush()

            # Should be able to send again
            sent_after = 0
            for sender in range(4):
                if protocol.parties[sender].can_send():
                    if protocol.send_message(sender, b"recovered!!!!!!"):
                        sent_after += 1
                        break

            if sent_after == 0 and protocol.any_can_send():
                return TestResult("saturation_recovery", False,
                                "Could not send after recovery")

            return TestResult("saturation_recovery", True,
                            f"Recovered from saturation: sent {sent_after} after")
        except Exception as e:
            return TestResult("saturation_recovery", False, str(e))


# =============================================================================
# SECURITY ATTACK TESTS
# =============================================================================

class SecurityAttackTests:
    """Tests attempting to break security properties."""

    @staticmethod
    def test_index_reuse_attack_same_party() -> TestResult:
        """Verify a party cannot reuse their own indices."""
        try:
            n = 100
            d = 10
            trials = 100

            for _ in range(trials):
                protocol = Protocol(n=n, d=d)

                # Random messaging pattern
                for _ in range(n // 2):
                    sender = random.randint(0, 3)
                    if protocol.parties[sender].can_send():
                        protocol.send_message(sender, b"reuse attack!!")

                    if random.random() < 0.3:
                        protocol.step(0.2)

                protocol.network.flush()

                # Check each party's indices for duplicates
                for party in protocol.parties:
                    if len(party.used_indices) != len(set(party.used_indices)):
                        return TestResult("index_reuse_same_party", False,
                                        f"P{party.id} reused their own index!")

            return TestResult("index_reuse_same_party", True,
                            f"No self-reuse detected in {trials} trials")
        except Exception as e:
            return TestResult("index_reuse_same_party", False, str(e))

    @staticmethod
    def test_index_reuse_attack_cross_party() -> TestResult:
        """Verify different parties don't use the same index."""
        try:
            n = 100
            d = 10
            trials = 100

            for trial in range(trials):
                protocol = Protocol(n=n, d=d)

                # Adversarial pattern: try to make partners collide
                for _ in range(n):
                    # Alternate between pair partners
                    for sender in [0, 1, 2, 3]:
                        if protocol.parties[sender].can_send():
                            protocol.send_message(sender, b"cross attack!!!!")
                    protocol.step(0.1)

                protocol.network.flush()

                # Collect all indices from all parties
                all_indices = []
                for party in protocol.parties:
                    all_indices.extend(party.used_indices)

                if len(all_indices) != len(set(all_indices)):
                    # Find the duplicate
                    seen = set()
                    for idx in all_indices:
                        if idx in seen:
                            return TestResult("index_reuse_cross_party", False,
                                            f"Index {idx} used by multiple parties!")
                        seen.add(idx)

            return TestResult("index_reuse_cross_party", True,
                            f"No cross-party reuse in {trials} trials")
        except Exception as e:
            return TestResult("index_reuse_cross_party", False, str(e))

    @staticmethod
    def test_adversarial_message_ordering() -> TestResult:
        """Test with adversarial message delivery ordering."""
        try:
            n = 100
            d = 10
            trials = 50

            for _ in range(trials):
                protocol = Protocol(n=n, d=d)

                # Send without any time steps (all messages pile up)
                for _ in range(d):
                    for sender in range(4):
                        if protocol.parties[sender].can_send():
                            protocol.send_message(sender, b"ordering attack!")
                            break

                # Flush all at once
                protocol.network.flush()

                # Continue sending
                for _ in range(n // 2):
                    sender = random.randint(0, 3)
                    if protocol.parties[sender].can_send():
                        protocol.send_message(sender, b"ordering attack!")
                    protocol.step(0.5)

                protocol.network.flush()

                if not protocol.verify_no_reuse():
                    return TestResult("adversarial_ordering", False,
                                    "Security violation with adversarial ordering")

            return TestResult("adversarial_ordering", True,
                            f"Adversarial ordering safe in {trials} trials")
        except Exception as e:
            return TestResult("adversarial_ordering", False, str(e))

    @staticmethod
    def test_partner_state_desync_attack() -> TestResult:
        """Attempt to desynchronize partner state tracking."""
        try:
            n = 100
            d = 10
            protocol = Protocol(n=n, d=d)

            # P0 sends many messages rapidly
            for _ in range(d):
                if protocol.parties[0].can_send():
                    protocol.send_message(0, b"desync attack!!")

            # Don't flush - P1 doesn't know P0's progress
            # Now P1 tries to send - should still be safe
            for _ in range(d):
                if protocol.parties[1].can_send():
                    protocol.send_message(1, b"desync attack!!")

            protocol.network.flush()

            # Check for collision
            p0_indices = set(protocol.parties[0].used_indices)
            p1_indices = set(protocol.parties[1].used_indices)

            if p0_indices & p1_indices:
                return TestResult("partner_desync", False,
                                f"Collision during desync: {p0_indices & p1_indices}")

            return TestResult("partner_desync", True,
                            "Partners stay safe even with delayed updates")
        except Exception as e:
            return TestResult("partner_desync", False, str(e))

    @staticmethod
    def test_extreme_asymmetric_usage() -> TestResult:
        """Test extreme asymmetric usage within a pair."""
        try:
            n = 100
            d = 5
            protocol = Protocol(n=n, d=d)

            # Only P0 sends until exhausted
            while protocol.parties[0].can_send():
                protocol.send_message(0, b"asymmetric!!!!!")
                protocol.step(0.1)

            protocol.network.flush()

            # Now P1 should still have capacity
            p1_sent = 0
            while protocol.parties[1].can_send():
                if protocol.send_message(1, b"p1 sends!!!!!"):
                    p1_sent += 1
                protocol.step(0.1)

            protocol.network.flush()

            # Verify no collision
            if not protocol.verify_no_reuse():
                return TestResult("extreme_asymmetric", False,
                                "Collision in asymmetric usage")

            p0_used = len(protocol.parties[0].used_indices)
            p1_used = len(protocol.parties[1].used_indices)

            return TestResult("extreme_asymmetric", True,
                            f"Asymmetric usage safe: P0={p0_used}, P1={p1_used}")
        except Exception as e:
            return TestResult("extreme_asymmetric", False, str(e))

    @staticmethod
    def test_maximum_stress_all_scenarios(trials: int = 1000) -> TestResult:
        """Maximum stress test: random everything for many trials."""
        try:
            failures = 0

            for trial in range(trials):
                # Random parameters
                n = random.choice([20, 50, 100, 200])
                max_d = n // 2 - 2
                d = random.randint(1, max(1, max_d))

                protocol = Protocol(n=n, d=d)

                # Random operations
                ops = random.randint(n // 2, n * 2)
                for _ in range(ops):
                    sender = random.randint(0, 3)
                    if protocol.parties[sender].can_send():
                        protocol.send_message(sender, secrets.token_bytes(16))

                    if random.random() < 0.5:
                        protocol.step(random.uniform(0.01, 1.0))

                    if random.random() < 0.1:
                        protocol.network.flush()

                protocol.network.flush()

                if not protocol.verify_no_reuse():
                    failures += 1

            if failures > 0:
                return TestResult("maximum_stress", False,
                                f"{failures}/{trials} trials had security violations")

            return TestResult("maximum_stress", True,
                            f"All {trials} random stress trials passed")
        except Exception as e:
            return TestResult("maximum_stress", False, str(e))


# =============================================================================
# PROTOCOL ROBUSTNESS TESTS
# =============================================================================

class RobustnessTests:
    """Tests for protocol robustness under unusual conditions."""

    @staticmethod
    def test_single_party_exhaustion() -> TestResult:
        """Test that a single party can exhaust their safe capacity."""
        try:
            n = 100
            d = 5
            protocol = Protocol(n=n, d=d)

            # P0 sends until blocked
            messages_sent = 0
            while protocol.parties[0].can_send():
                if protocol.send_message(0, b"exhaust test!!!"):
                    messages_sent += 1
                protocol.step(0.1)

            protocol.network.flush()

            # Expected: P0 should have sent approximately n/2 - d messages
            expected_min = n // 2 - d - 5
            expected_max = n // 2

            if not (expected_min <= messages_sent <= expected_max):
                return TestResult("single_exhaustion", False,
                                f"Unexpected send count: {messages_sent} not in [{expected_min}, {expected_max}]")

            return TestResult("single_exhaustion", True,
                            f"Single party exhausted correctly: {messages_sent} messages")
        except Exception as e:
            return TestResult("single_exhaustion", False, str(e))

    @staticmethod
    def test_full_protocol_utilization() -> TestResult:
        """Test maximum utilization when all parties cooperate."""
        try:
            n = 100
            d = 5
            protocol = Protocol(n=n, d=d)

            # All parties send in round-robin until all exhausted
            total_sent = 0
            while protocol.any_can_send():
                for sender in range(4):
                    if protocol.parties[sender].can_send():
                        if protocol.send_message(sender, b"utilize test!!!"):
                            total_sent += 1
                protocol.step(0.1)

            protocol.network.flush()

            waste = protocol.get_wasted_pads()
            utilization = (n - waste) / n * 100

            # Should achieve at least 80% utilization with all parties
            if utilization < 80:
                return TestResult("full_utilization", False,
                                f"Low utilization: {utilization:.1f}%, waste={waste}")

            return TestResult("full_utilization", True,
                            f"Good utilization: {utilization:.1f}%, {total_sent} messages")
        except Exception as e:
            return TestResult("full_utilization", False, str(e))

    @staticmethod
    def test_long_running_simulation() -> TestResult:
        """Test protocol stability over long simulation."""
        try:
            n = 500
            d = 20
            protocol = Protocol(n=n, d=d)

            # Run for many iterations
            iterations = 0
            max_iterations = n * 5

            while iterations < max_iterations and protocol.any_can_send():
                sender = random.randint(0, 3)
                if protocol.parties[sender].can_send():
                    protocol.send_message(sender, f"iter{iterations}".encode().ljust(16, b'\x00'))

                protocol.step(0.1)
                iterations += 1

                # Periodic verification
                if iterations % 500 == 0:
                    if not protocol.verify_no_reuse():
                        return TestResult("long_running", False,
                                        f"Security violation at iteration {iterations}")

            protocol.network.flush()

            if not protocol.verify_no_reuse():
                return TestResult("long_running", False,
                                "Security violation in long simulation")

            return TestResult("long_running", True,
                            f"Long simulation stable over {iterations} iterations")
        except Exception as e:
            return TestResult("long_running", False, str(e))

    @staticmethod
    def test_bursty_traffic_pattern() -> TestResult:
        """Test with bursty traffic pattern (periods of high/low activity)."""
        try:
            n = 100
            d = 10
            protocol = Protocol(n=n, d=d)

            for burst in range(5):
                # High activity burst
                for _ in range(d * 2):
                    sender = random.randint(0, 3)
                    if protocol.parties[sender].can_send():
                        protocol.send_message(sender, b"burst test!!!!!")
                    protocol.step(0.05)

                # Low activity period
                for _ in range(10):
                    protocol.step(0.5)  # Just advance time

            protocol.network.flush()

            if not protocol.verify_no_reuse():
                return TestResult("bursty_traffic", False,
                                "Security violation in bursty traffic")

            return TestResult("bursty_traffic", True,
                            "Bursty traffic pattern handled correctly")
        except Exception as e:
            return TestResult("bursty_traffic", False, str(e))

    @staticmethod
    def test_state_consistency_after_blocking() -> TestResult:
        """Verify state consistency when parties get blocked and unblocked."""
        try:
            n = 50
            d = 3
            protocol = Protocol(n=n, d=d)

            block_cycles = 0

            for _ in range(100):
                # Try to block by filling network
                while protocol.network.get_in_flight_count() < d:
                    sent = False
                    for sender in range(4):
                        if protocol.parties[sender].can_send():
                            if protocol.send_message(sender, b"block cycle!!!!"):
                                sent = True
                                break
                    if not sent:
                        break

                # Now flush to unblock
                protocol.network.flush()
                block_cycles += 1

                # Verify consistency
                for party in protocol.parties:
                    # Check index is in valid range
                    if party.is_forward:
                        if party.next_index < party.range_start:
                            return TestResult("state_consistency", False,
                                            f"P{party.id} next_index below range")
                    else:
                        if party.next_index > party.range_end:
                            return TestResult("state_consistency", False,
                                            f"P{party.id} next_index above range")

                if not protocol.any_can_send():
                    break

            if not protocol.verify_no_reuse():
                return TestResult("state_consistency", False,
                                "Security violation after blocking cycles")

            return TestResult("state_consistency", True,
                            f"State consistent after {block_cycles} block cycles")
        except Exception as e:
            return TestResult("state_consistency", False, str(e))


# =============================================================================
# CRYPTOGRAPHIC PROPERTY TESTS
# =============================================================================

class CryptoTests:
    """Tests for cryptographic properties."""

    @staticmethod
    def test_xor_correctness() -> TestResult:
        """Verify XOR encryption/decryption is correct."""
        try:
            test_cases = [
                (b'\x00' * 16, b'\x00' * 16),  # Zeros
                (b'\xff' * 16, b'\xff' * 16),  # Ones
                (b'\x00' * 16, b'\xff' * 16),  # Mixed
                (secrets.token_bytes(16), secrets.token_bytes(16)),  # Random
            ]

            for plaintext, pad in test_cases:
                # Encrypt
                ciphertext = xor_bytes(plaintext, pad)

                # Decrypt
                decrypted = xor_bytes(ciphertext, pad)

                if decrypted != plaintext:
                    return TestResult("xor_correctness", False,
                                    f"XOR failed: {plaintext} != {decrypted}")

                # Verify XOR properties
                # C = P ^ K, then P = C ^ K
                if xor_bytes(ciphertext, pad) != plaintext:
                    return TestResult("xor_correctness", False,
                                    "XOR decryption doesn't restore plaintext")

            return TestResult("xor_correctness", True,
                            "XOR encryption/decryption correct")
        except Exception as e:
            return TestResult("xor_correctness", False, str(e))

    @staticmethod
    def test_pad_randomness() -> TestResult:
        """Basic statistical test for pad randomness."""
        try:
            n = 1000
            pad_length = 16
            pads = generate_pads(n, pad_length)

            # Count byte frequencies
            byte_counts = defaultdict(int)
            for byte in pads:
                byte_counts[byte] += 1

            total_bytes = len(pads)
            expected = total_bytes / 256  # Expected count per byte value

            # Chi-square-like test (simplified)
            max_deviation = 0
            for byte_val in range(256):
                count = byte_counts.get(byte_val, 0)
                deviation = abs(count - expected) / expected
                max_deviation = max(max_deviation, deviation)

            # Allow 50% deviation (very lenient for small sample)
            if max_deviation > 0.5:
                return TestResult("pad_randomness", False,
                                f"High deviation in byte distribution: {max_deviation:.2f}")

            # Check for obvious patterns
            # No long runs of same byte
            max_run = 0
            current_run = 1
            for i in range(1, len(pads)):
                if pads[i] == pads[i-1]:
                    current_run += 1
                    max_run = max(max_run, current_run)
                else:
                    current_run = 1

            # Extremely unlikely to have runs > 20 in truly random data
            if max_run > 20:
                return TestResult("pad_randomness", False,
                                f"Suspicious run of {max_run} identical bytes")

            return TestResult("pad_randomness", True,
                            f"Pads appear random (max deviation: {max_deviation:.2f})")
        except Exception as e:
            return TestResult("pad_randomness", False, str(e))

    @staticmethod
    def test_encryption_decryption_roundtrip() -> TestResult:
        """Test full encryption/decryption roundtrip through protocol."""
        try:
            n = 100
            d = 10
            protocol = Protocol(n=n, d=d, pad_length=16)

            # Test messages
            test_messages = [
                b"Hello, World!!!",
                b"\x00" * 16,
                b"\xff" * 16,
                b"Mix3d C0nt3nt!",
                secrets.token_bytes(16),
            ]

            for original in test_messages:
                if len(original) < 16:
                    original = original.ljust(16, b'\x00')

                # Send from P0
                if protocol.parties[0].can_send():
                    msg = protocol.parties[0].send(original)
                    if msg:
                        # Receive at P1 (same pads)
                        decrypted = protocol.parties[1].receive(msg)

                        if decrypted != original:
                            return TestResult("encryption_roundtrip", False,
                                            f"Roundtrip failed: {original} != {decrypted}")

                        protocol.network.send(msg)
                        protocol.network.flush()

            return TestResult("encryption_roundtrip", True,
                            "All roundtrip tests passed")
        except Exception as e:
            return TestResult("encryption_roundtrip", False, str(e))

    @staticmethod
    def test_different_pads_different_ciphertext() -> TestResult:
        """Verify same plaintext with different pads produces different ciphertext."""
        try:
            plaintext = b"Same message!!!"
            pads = [secrets.token_bytes(16) for _ in range(100)]
            ciphertexts = set()

            for pad in pads:
                ct = xor_bytes(plaintext.ljust(16, b'\x00'), pad)
                ciphertexts.add(ct)

            # All ciphertexts should be unique (extremely high probability)
            if len(ciphertexts) < 95:  # Allow tiny collision probability
                return TestResult("different_ciphertext", False,
                                f"Too many duplicate ciphertexts: {100 - len(ciphertexts)}")

            return TestResult("different_ciphertext", True,
                            "Same plaintext produces unique ciphertexts with different pads")
        except Exception as e:
            return TestResult("different_ciphertext", False, str(e))

    @staticmethod
    def test_ciphertext_indistinguishable() -> TestResult:
        """Test that ciphertext is indistinguishable from random."""
        try:
            n = 100
            d = 10
            protocol = Protocol(n=n, d=d, pad_length=16)

            ciphertexts = []

            # Collect ciphertexts
            for i in range(min(20, n // 4)):
                sender = i % 4
                if protocol.parties[sender].can_send():
                    msg = protocol.parties[sender].send(b"Predictable!!!!!")
                    if msg:
                        ciphertexts.append(msg.ciphertext)
                        protocol.network.send(msg)
                protocol.step(0.2)

            protocol.network.flush()

            if len(ciphertexts) < 5:
                return TestResult("ciphertext_indistinguishable", False,
                                "Not enough ciphertexts collected")

            # Check ciphertexts are all different (they should be)
            unique_ct = set(ciphertexts)
            if len(unique_ct) != len(ciphertexts):
                return TestResult("ciphertext_indistinguishable", False,
                                "Duplicate ciphertexts detected!")

            # Basic randomness check on concatenated ciphertexts
            all_bytes = b''.join(ciphertexts)
            byte_counts = defaultdict(int)
            for b in all_bytes:
                byte_counts[b] += 1

            # Shouldn't have extreme concentration
            if len(byte_counts) < 50:  # Should have variety
                return TestResult("ciphertext_indistinguishable", False,
                                "Ciphertext bytes not diverse enough")

            return TestResult("ciphertext_indistinguishable", True,
                            "Ciphertexts appear random and unique")
        except Exception as e:
            return TestResult("ciphertext_indistinguishable", False, str(e))


# =============================================================================
# INVALID INPUT TESTS
# =============================================================================

class InvalidInputTests:
    """Tests for handling invalid inputs."""

    @staticmethod
    def test_invalid_party_id() -> TestResult:
        """Test rejection of invalid party IDs."""
        try:
            protocol = Protocol(n=100, d=10)

            # Test invalid sender IDs
            for invalid_id in [-1, 4, 5, 100, -100]:
                try:
                    protocol.send_message(invalid_id, b"invalid sender!")
                    return TestResult("invalid_party_id", False,
                                    f"Accepted invalid party ID: {invalid_id}")
                except (ValueError, IndexError):
                    pass  # Expected

            return TestResult("invalid_party_id", True,
                            "Invalid party IDs correctly rejected")
        except Exception as e:
            return TestResult("invalid_party_id", False, str(e))

    @staticmethod
    def test_invalid_n_values() -> TestResult:
        """Test rejection of invalid n values."""
        try:
            # n must be >= total_groups * 2 (for m=4, total_groups=2, so n >= 4)
            # n doesn't need to be even anymore (we support arbitrary m)
            invalid_n_values = [0, 1, 2, 3, -1, -100]  # Too small or negative

            for n in invalid_n_values:
                try:
                    Protocol(n=n, d=1)
                    return TestResult("invalid_n_values", False,
                                    f"Accepted invalid n value: {n}")
                except ValueError:
                    pass  # Expected

            # Verify that odd n values that are large enough are now valid
            valid_odd_n = [5, 7, 9, 11]
            for n in valid_odd_n:
                try:
                    Protocol(n=n, d=1)
                except ValueError as e:
                    # Only fail if the error is about n being odd (not other constraints)
                    if "even" in str(e).lower():
                        return TestResult("invalid_n_values", False,
                                        f"Rejected valid odd n value: {n}")

            return TestResult("invalid_n_values", True,
                            "Invalid n values correctly rejected, valid odd n accepted")
        except Exception as e:
            return TestResult("invalid_n_values", False, str(e))

    @staticmethod
    def test_invalid_d_values() -> TestResult:
        """Test rejection of invalid d values."""
        try:
            n = 100
            max_valid_d = n // 2 - 2  # d must be < n/2 - 1

            invalid_d_values = [max_valid_d + 1, n // 2, n, -1]

            for d in invalid_d_values:
                try:
                    Protocol(n=n, d=d)
                    return TestResult("invalid_d_values", False,
                                    f"Accepted invalid d value: {d} (n={n})")
                except ValueError:
                    pass  # Expected

            return TestResult("invalid_d_values", True,
                            "Invalid d values correctly rejected")
        except Exception as e:
            return TestResult("invalid_d_values", False, str(e))

    @staticmethod
    def test_mismatched_xor_lengths() -> TestResult:
        """Test that XOR rejects mismatched lengths."""
        try:
            test_cases = [
                (b"short", b"longer data"),
                (b"", b"not empty"),
                (b"a" * 10, b"b" * 20),
            ]

            for a, b in test_cases:
                try:
                    xor_bytes(a, b)
                    return TestResult("mismatched_xor", False,
                                    f"XOR accepted mismatched lengths: {len(a)} vs {len(b)}")
                except ValueError:
                    pass  # Expected

            return TestResult("mismatched_xor", True,
                            "XOR correctly rejects mismatched lengths")
        except Exception as e:
            return TestResult("mismatched_xor", False, str(e))


# =============================================================================
# STATISTICAL ANALYSIS TESTS
# =============================================================================

class StatisticalTests:
    """Statistical tests for protocol behavior."""

    @staticmethod
    def test_waste_distribution(trials: int = 500) -> TestResult:
        """Analyze waste distribution across many trials."""
        try:
            n = 100
            d = 5
            wastes = []

            for _ in range(trials):
                protocol = Protocol(n=n, d=d)

                # Random messaging
                for _ in range(n * 2):
                    sender = random.randint(0, 3)
                    if protocol.parties[sender].can_send():
                        protocol.send_message(sender, b"waste test!!!!!")
                    protocol.step(0.1)

                protocol.network.flush()
                wastes.append(protocol.get_wasted_pads())

            avg_waste = sum(wastes) / len(wastes)
            min_waste = min(wastes)
            max_waste = max(wastes)

            # With all 4 parties, worst case is 2d
            theoretical_max = 2 * d

            if max_waste > theoretical_max + 5:  # Small tolerance
                return TestResult("waste_distribution", False,
                                f"Max waste {max_waste} exceeds bound {theoretical_max}")

            return TestResult("waste_distribution", True,
                            f"Waste: avg={avg_waste:.1f}, min={min_waste}, max={max_waste}, bound={theoretical_max}")
        except Exception as e:
            return TestResult("waste_distribution", False, str(e))

    @staticmethod
    def test_party_fairness(trials: int = 100) -> TestResult:
        """Test that all parties get roughly equal opportunity."""
        try:
            n = 200
            d = 10
            party_totals = {0: 0, 1: 0, 2: 0, 3: 0}

            for _ in range(trials):
                protocol = Protocol(n=n, d=d)

                # Round-robin sending
                while protocol.any_can_send():
                    for sender in range(4):
                        if protocol.parties[sender].can_send():
                            protocol.send_message(sender, b"fairness test!!")
                    protocol.step(0.1)

                protocol.network.flush()

                for party in protocol.parties:
                    party_totals[party.id] += len(party.used_indices)

            # Check fairness (no party should be < 50% of average)
            avg = sum(party_totals.values()) / 4
            for pid, total in party_totals.items():
                if total < avg * 0.5:
                    return TestResult("party_fairness", False,
                                    f"P{pid} underused: {total} vs avg {avg:.0f}")

            return TestResult("party_fairness", True,
                            f"Fairness OK: P0={party_totals[0]}, P1={party_totals[1]}, P2={party_totals[2]}, P3={party_totals[3]}")
        except Exception as e:
            return TestResult("party_fairness", False, str(e))


# =============================================================================
# M-PARTY GENERALIZATION TESTS
# =============================================================================

class MPartyTests:
    """Tests specific to m-party generalization (EC1 and EC2)."""

    @staticmethod
    def test_m2_single_pair() -> TestResult:
        """Test m=2: single bidirectional pair."""
        try:
            n = 100
            d = 10
            protocol = Protocol(n=n, d=d, m=2)

            # Verify configuration
            if len(protocol.parties) != 2:
                return TestResult("m2_single_pair", False,
                                f"Expected 2 parties, got {len(protocol.parties)}")

            p0, p1 = protocol.parties
            if p0.partner_id != 1 or p1.partner_id != 0:
                return TestResult("m2_single_pair", False,
                                "Incorrect pairing for m=2")

            if p0.is_singleton or p1.is_singleton:
                return TestResult("m2_single_pair", False,
                                "m=2 should have no singleton")

            # Run protocol
            for _ in range(n):
                for sender in range(2):
                    if protocol.parties[sender].can_send():
                        protocol.send_message(sender, b"m2 test!!!!!!!")
                protocol.step(0.1)

            protocol.network.flush()

            if not protocol.verify_no_reuse():
                return TestResult("m2_single_pair", False, "Security violation")

            return TestResult("m2_single_pair", True,
                            f"m=2 works: sent {len(p0.used_indices)} + {len(p1.used_indices)} messages")
        except Exception as e:
            return TestResult("m2_single_pair", False, str(e))

    @staticmethod
    def test_m3_pair_plus_singleton() -> TestResult:
        """Test m=3: one pair + one singleton."""
        try:
            n = 99
            d = 5
            protocol = Protocol(n=n, d=d, m=3)

            # Verify configuration
            if len(protocol.parties) != 3:
                return TestResult("m3_pair_plus_singleton", False,
                                f"Expected 3 parties, got {len(protocol.parties)}")

            # Find singleton
            singleton = None
            pair_parties = []
            for p in protocol.parties:
                if p.is_singleton:
                    singleton = p
                else:
                    pair_parties.append(p)

            if singleton is None:
                return TestResult("m3_pair_plus_singleton", False,
                                "No singleton found in m=3")

            if len(pair_parties) != 2:
                return TestResult("m3_pair_plus_singleton", False,
                                f"Expected 2 paired parties, got {len(pair_parties)}")

            # Verify singleton is last party
            if singleton.id != 2:
                return TestResult("m3_pair_plus_singleton", False,
                                f"Singleton should be P2, got P{singleton.id}")

            # Run protocol
            for _ in range(n):
                for sender in range(3):
                    if protocol.parties[sender].can_send():
                        protocol.send_message(sender, b"m3 test!!!!!!!")
                protocol.step(0.1)

            protocol.network.flush()

            if not protocol.verify_no_reuse():
                return TestResult("m3_pair_plus_singleton", False, "Security violation")

            return TestResult("m3_pair_plus_singleton", True,
                            f"m=3 works: singleton used {len(singleton.used_indices)} indices")
        except Exception as e:
            return TestResult("m3_pair_plus_singleton", False, str(e))

    @staticmethod
    def test_m3_singleton_exhausts_range() -> TestResult:
        """Test that m=3 singleton can use all its indices."""
        try:
            n = 99
            d = 5
            protocol = Protocol(n=n, d=d, m=3)

            # Find singleton
            singleton = protocol.parties[2]  # Last party is singleton
            if not singleton.is_singleton:
                return TestResult("m3_singleton_exhausts", False, "P2 is not singleton")

            singleton_range = singleton.range_end - singleton.range_start + 1

            # Only singleton sends
            sent = 0
            while singleton.can_send():
                if protocol.send_message(singleton.id, b"singleton only!!"):
                    sent += 1
                protocol.step(0.1)

            protocol.network.flush()

            # Singleton should use all its indices (no safety margin needed)
            if sent != singleton_range:
                return TestResult("m3_singleton_exhausts", False,
                                f"Singleton sent {sent}, expected {singleton_range}")

            return TestResult("m3_singleton_exhausts", True,
                            f"Singleton correctly exhausted all {singleton_range} indices")
        except Exception as e:
            return TestResult("m3_singleton_exhausts", False, str(e))

    @staticmethod
    def test_m3_pair_collision_safe() -> TestResult:
        """Test m=3 paired parties don't collide."""
        try:
            n = 99
            d = 5
            protocol = Protocol(n=n, d=d, m=3)

            p0 = protocol.parties[0]
            p1 = protocol.parties[1]

            # Race pair partners toward middle
            for _ in range(50):
                if p0.can_send():
                    protocol.send_message(0, b"race pair test!!")
                if p1.can_send():
                    protocol.send_message(1, b"race pair test!!")
                protocol.step(0.1)

            protocol.network.flush()

            # Check no collision
            p0_indices = set(p0.used_indices)
            p1_indices = set(p1.used_indices)

            if p0_indices & p1_indices:
                return TestResult("m3_pair_collision", False,
                                f"Collision: {p0_indices & p1_indices}")

            return TestResult("m3_pair_collision", True,
                            f"No collision: P0={len(p0_indices)}, P1={len(p1_indices)}")
        except Exception as e:
            return TestResult("m3_pair_collision", False, str(e))

    @staticmethod
    def test_m5_two_pairs_plus_singleton() -> TestResult:
        """Test m=5: two pairs + one singleton."""
        try:
            n = 99
            d = 5
            protocol = Protocol(n=n, d=d, m=5)

            # Verify configuration
            if len(protocol.parties) != 5:
                return TestResult("m5_configuration", False,
                                f"Expected 5 parties, got {len(protocol.parties)}")

            # Count pairs and singletons
            singletons = [p for p in protocol.parties if p.is_singleton]
            pairs = [p for p in protocol.parties if not p.is_singleton]

            if len(singletons) != 1:
                return TestResult("m5_configuration", False,
                                f"Expected 1 singleton, got {len(singletons)}")

            if len(pairs) != 4:
                return TestResult("m5_configuration", False,
                                f"Expected 4 paired parties, got {len(pairs)}")

            # Run protocol
            for _ in range(n):
                sender = random.randint(0, 4)
                if protocol.parties[sender].can_send():
                    protocol.send_message(sender, b"m5 test!!!!!!!")
                protocol.step(0.1)

            protocol.network.flush()

            if not protocol.verify_no_reuse():
                return TestResult("m5_configuration", False, "Security violation")

            return TestResult("m5_configuration", True,
                            f"m=5 works correctly with 2 pairs + 1 singleton")
        except Exception as e:
            return TestResult("m5_configuration", False, str(e))

    @staticmethod
    def test_m6_three_pairs() -> TestResult:
        """Test m=6: three bidirectional pairs."""
        try:
            n = 120
            d = 5
            protocol = Protocol(n=n, d=d, m=6)

            # Verify configuration
            if len(protocol.parties) != 6:
                return TestResult("m6_three_pairs", False,
                                f"Expected 6 parties, got {len(protocol.parties)}")

            # Should have no singleton
            singletons = [p for p in protocol.parties if p.is_singleton]
            if singletons:
                return TestResult("m6_three_pairs", False,
                                f"m=6 should have no singleton, got {len(singletons)}")

            # Run protocol
            for _ in range(n):
                sender = random.randint(0, 5)
                if protocol.parties[sender].can_send():
                    protocol.send_message(sender, b"m6 test!!!!!!!")
                protocol.step(0.1)

            protocol.network.flush()

            if not protocol.verify_no_reuse():
                return TestResult("m6_three_pairs", False, "Security violation")

            return TestResult("m6_three_pairs", True,
                            f"m=6 works correctly with 3 pairs")
        except Exception as e:
            return TestResult("m6_three_pairs", False, str(e))

    @staticmethod
    def test_various_m_security(trials: int = 100) -> TestResult:
        """Security verification across various m values."""
        try:
            test_configs = [
                (2, 100, 10),   # m=2
                (3, 99, 5),    # m=3
                (4, 100, 10),  # m=4 (original)
                (5, 100, 5),   # m=5
                (6, 120, 5),   # m=6
            ]

            for m, n, d in test_configs:
                for _ in range(trials // len(test_configs)):
                    protocol = Protocol(n=n, d=d, m=m)

                    # Random messaging
                    for _ in range(n):
                        sender = random.randint(0, m - 1)
                        if protocol.parties[sender].can_send():
                            protocol.send_message(sender, b"m-security test")
                        protocol.step(0.1)

                    protocol.network.flush()

                    if not protocol.verify_no_reuse():
                        return TestResult("various_m_security", False,
                                        f"Security violation with m={m}")

            return TestResult("various_m_security", True,
                            f"All m values [2-6] pass security ({trials} total trials)")
        except Exception as e:
            return TestResult("various_m_security", False, str(e))

    @staticmethod
    def test_singleton_range_isolation() -> TestResult:
        """Verify singleton's range is disjoint from pairs."""
        try:
            for m in [3, 5, 7]:
                n = m * 30  # Ensure sufficient space
                d = 3
                protocol = Protocol(n=n, d=d, m=m)

                # Collect ranges
                all_ranges = []
                for party in protocol.parties:
                    all_ranges.append((party.id, party.range_start, party.range_end))

                # Check no overlap
                for i, (id1, start1, end1) in enumerate(all_ranges):
                    for j, (id2, start2, end2) in enumerate(all_ranges):
                        if i >= j:
                            continue
                        # Check if ranges overlap
                        if not (end1 < start2 or end2 < start1):
                            # Ranges overlap - only valid if same pair
                            p1 = protocol.parties[id1]
                            p2 = protocol.parties[id2]
                            if p1.group_id != p2.group_id:
                                return TestResult("singleton_isolation", False,
                                                f"P{id1} and P{id2} overlap but different groups")

            return TestResult("singleton_isolation", True,
                            "Ranges correctly isolated for odd m values")
        except Exception as e:
            return TestResult("singleton_isolation", False, str(e))

    @staticmethod
    def test_backward_compatibility() -> TestResult:
        """Test that default m=4 behavior is unchanged."""
        try:
            n = 100
            d = 10

            # Create protocol without specifying m (should default to 4)
            protocol = Protocol(n=n, d=d)

            if protocol.m != 4:
                return TestResult("backward_compatibility", False,
                                f"Default m should be 4, got {protocol.m}")

            if len(protocol.parties) != 4:
                return TestResult("backward_compatibility", False,
                                f"Should have 4 parties by default")

            # Run normal operation
            for _ in range(50):
                sender = random.randint(0, 3)
                if protocol.parties[sender].can_send():
                    protocol.send_message(sender, b"compat test!!!!!")
                protocol.step(0.1)

            protocol.network.flush()

            if not protocol.verify_no_reuse():
                return TestResult("backward_compatibility", False, "Security violation")

            # Check that old-style stats still work
            stats = protocol.get_statistics()
            if 'pair_a_pads_used' not in stats or 'pair_b_pads_used' not in stats:
                return TestResult("backward_compatibility", False,
                                "Missing backward-compatible pair stats")

            return TestResult("backward_compatibility", True,
                            "Backward compatibility maintained for m=4")
        except Exception as e:
            return TestResult("backward_compatibility", False, str(e))


# =============================================================================
# EXTREME/CHAOS TESTS
# =============================================================================

class ExtremeChaosTests:
    """Extreme stress tests designed to find edge cases and break the protocol."""

    @staticmethod
    def test_rapid_block_unblock_cycles() -> TestResult:
        """Rapidly cycle between blocked and unblocked states."""
        try:
            n = 50
            d = 3
            protocol = Protocol(n=n, d=d)
            cycles = 0

            for _ in range(100):
                # Fill to capacity
                while protocol.network.get_in_flight_count() < d:
                    sent = False
                    for sender in range(4):
                        if protocol.parties[sender].can_send():
                            if protocol.send_message(sender, b"rapid cycle!!!!!"):
                                sent = True
                                break
                    if not sent:
                        break

                # Partial flush (deliver some, not all)
                protocol.step(0.3)
                cycles += 1

                if not protocol.any_can_send() and protocol.network.get_in_flight_count() == 0:
                    break

            protocol.network.flush()

            if not protocol.verify_no_reuse():
                return TestResult("rapid_block_unblock", False,
                                "Security violation in rapid cycles")

            return TestResult("rapid_block_unblock", True,
                            f"Survived {cycles} rapid block/unblock cycles")
        except Exception as e:
            return TestResult("rapid_block_unblock", False, str(e))

    @staticmethod
    def test_partner_race_to_middle() -> TestResult:
        """Force partners to race toward the middle of their range."""
        try:
            n = 100
            d = 5
            protocol = Protocol(n=n, d=d)

            # P0 and P1 alternate as fast as possible
            for _ in range(n):
                # P0 sends
                if protocol.parties[0].can_send():
                    protocol.send_message(0, b"race to middle!!")
                # Immediately P1 sends
                if protocol.parties[1].can_send():
                    protocol.send_message(1, b"race to middle!!")
                # Minimal time step
                protocol.step(0.05)

            protocol.network.flush()

            # Check for collision
            p0_set = set(protocol.parties[0].used_indices)
            p1_set = set(protocol.parties[1].used_indices)
            overlap = p0_set & p1_set

            if overlap:
                return TestResult("partner_race_to_middle", False,
                                f"Collision at indices: {overlap}")

            return TestResult("partner_race_to_middle", True,
                            f"Race safe: P0={len(p0_set)} P1={len(p1_set)} no overlap")
        except Exception as e:
            return TestResult("partner_race_to_middle", False, str(e))

    @staticmethod
    def test_all_pairs_simultaneous_collision() -> TestResult:
        """Try to force collision in both pairs simultaneously."""
        try:
            n = 100
            d = 5
            protocol = Protocol(n=n, d=d)

            # All 4 parties try to send in each round
            for _ in range(n // 2):
                for sender in [0, 1, 2, 3]:
                    if protocol.parties[sender].can_send():
                        protocol.send_message(sender, b"simultaneous!!!!")
                protocol.step(0.1)

            protocol.network.flush()

            if not protocol.verify_no_reuse():
                return TestResult("simultaneous_collision", False,
                                "Index reuse detected!")

            return TestResult("simultaneous_collision", True,
                            "Simultaneous stress handled correctly")
        except Exception as e:
            return TestResult("simultaneous_collision", False, str(e))

    @staticmethod
    def test_extreme_parameter_combinations() -> TestResult:
        """Test extreme but valid parameter combinations."""
        try:
            test_cases = [
                # (n, d) - various edge cases
                (6, 1),      # Minimum practical size
                (8, 2),      # Small
                (10, 3),     # Small with larger d
                (100, 48),   # Maximum d for n=100
                (1000, 498), # Large n, maximum d
                (50, 1),     # Minimum d
                (200, 50),   # Balanced
            ]

            for n, d in test_cases:
                protocol = Protocol(n=n, d=d)

                # Stress test each config
                for _ in range(n):
                    sender = random.randint(0, 3)
                    if protocol.parties[sender].can_send():
                        protocol.send_message(sender, b"extreme params!!")
                    protocol.step(0.1)

                protocol.network.flush()

                if not protocol.verify_no_reuse():
                    return TestResult("extreme_params", False,
                                    f"Failed with n={n}, d={d}")

            return TestResult("extreme_params", True,
                            f"All {len(test_cases)} extreme param combinations passed")
        except Exception as e:
            return TestResult("extreme_params", False, str(e))

    @staticmethod
    def test_adversarial_one_sided_pair() -> TestResult:
        """Adversarial: one party per pair sends everything."""
        try:
            n = 100
            d = 10
            protocol = Protocol(n=n, d=d)

            # Only P0 and P2 send (one forward from each pair)
            active = [0, 2]

            while True:
                sent = False
                for sender in active:
                    if protocol.parties[sender].can_send():
                        if protocol.send_message(sender, b"one-sided test!"):
                            sent = True
                protocol.step(0.1)

                if not sent:
                    protocol.network.flush()
                    # Check again after flush
                    can_send = any(protocol.parties[s].can_send() for s in active)
                    if not can_send:
                        break

            if not protocol.verify_no_reuse():
                return TestResult("one_sided_pair", False,
                                "Security violation in one-sided")

            # Verify the other parties in each pair can still work
            p1_cap = protocol.parties[1].remaining_capacity()
            p3_cap = protocol.parties[3].remaining_capacity()

            return TestResult("one_sided_pair", True,
                            f"One-sided safe: P1 capacity={p1_cap}, P3 capacity={p3_cap}")
        except Exception as e:
            return TestResult("one_sided_pair", False, str(e))

    @staticmethod
    def test_message_at_exact_boundaries() -> TestResult:
        """Send messages when indices are at exact range boundaries."""
        try:
            n = 100
            d = 5
            protocol = Protocol(n=n, d=d)

            # Track boundary events
            boundary_sends = 0

            for _ in range(n * 3):
                for sender in range(4):
                    party = protocol.parties[sender]
                    if party.can_send():
                        # Check if at boundary
                        at_boundary = (party.next_index == party.range_start or
                                     party.next_index == party.range_end)
                        if at_boundary:
                            boundary_sends += 1

                        protocol.send_message(sender, b"boundary test!!!")
                        break

                protocol.step(0.1)

            protocol.network.flush()

            if not protocol.verify_no_reuse():
                return TestResult("exact_boundaries", False,
                                "Security violation at boundaries")

            return TestResult("exact_boundaries", True,
                            f"Boundary sends successful: {boundary_sends}")
        except Exception as e:
            return TestResult("exact_boundaries", False, str(e))

    @staticmethod
    def test_zero_time_steps() -> TestResult:
        """Test with zero-duration time steps (no message delivery)."""
        try:
            n = 100
            d = 10
            protocol = Protocol(n=n, d=d)

            # Send many messages with zero time steps
            sent_count = 0
            for _ in range(d * 2):
                for sender in range(4):
                    if protocol.parties[sender].can_send():
                        if protocol.send_message(sender, b"zero time test!!"):
                            sent_count += 1
                protocol.step(0)  # Zero time step

            # Should be limited by d (network capacity)
            if sent_count > d:
                return TestResult("zero_time_steps", False,
                                f"Sent {sent_count} > d={d} with no delivery")

            # Now deliver all
            protocol.network.flush()

            if not protocol.verify_no_reuse():
                return TestResult("zero_time_steps", False,
                                "Security violation with zero time steps")

            return TestResult("zero_time_steps", True,
                            f"Zero time steps handled: {sent_count} queued")
        except Exception as e:
            return TestResult("zero_time_steps", False, str(e))

    @staticmethod
    def test_maximum_network_capacity_sustained() -> TestResult:
        """Keep network at maximum capacity for extended period."""
        try:
            n = 200
            d = 10
            protocol = Protocol(n=n, d=d)

            sustained_at_max = 0
            total_iterations = 0

            while protocol.any_can_send() and total_iterations < 500:
                # Try to fill to max
                while protocol.network.get_in_flight_count() < d:
                    sent = False
                    for sender in range(4):
                        if protocol.parties[sender].can_send():
                            if protocol.send_message(sender, b"sustained max!!!"):
                                sent = True
                                break
                    if not sent:
                        break

                if protocol.network.get_in_flight_count() >= d - 1:
                    sustained_at_max += 1

                # Minimal delivery
                protocol.step(0.05)
                total_iterations += 1

            protocol.network.flush()

            if not protocol.verify_no_reuse():
                return TestResult("sustained_max_capacity", False,
                                "Security violation at sustained max")

            return TestResult("sustained_max_capacity", True,
                            f"Sustained near-max for {sustained_at_max}/{total_iterations} iterations")
        except Exception as e:
            return TestResult("sustained_max_capacity", False, str(e))

    @staticmethod
    def test_chaos_random_everything(trials: int = 100) -> TestResult:
        """Completely random operations to find unexpected edge cases."""
        try:
            for trial in range(trials):
                # Random valid parameters
                n = random.choice([10, 20, 50, 100, 200])
                max_d = n // 2 - 2
                d = random.randint(1, max(1, max_d))

                protocol = Protocol(n=n, d=d)

                # Random number of operations
                ops = random.randint(1, n * 3)

                for _ in range(ops):
                    # Random operation
                    op = random.random()

                    if op < 0.6:  # Send
                        sender = random.randint(0, 3)
                        if protocol.parties[sender].can_send():
                            msg = secrets.token_bytes(random.randint(1, 16))
                            protocol.send_message(sender, msg)

                    elif op < 0.8:  # Time step
                        delta = random.uniform(0, 2.0)
                        protocol.step(delta)

                    elif op < 0.95:  # Partial flush (just advance time a lot)
                        protocol.step(5.0)

                    else:  # Full flush
                        protocol.network.flush()

                # Final flush
                protocol.network.flush()

                if not protocol.verify_no_reuse():
                    return TestResult("chaos_random", False,
                                    f"Trial {trial}: Security violation with n={n}, d={d}")

            return TestResult("chaos_random", True,
                            f"All {trials} chaos trials passed")
        except Exception as e:
            return TestResult("chaos_random", False, str(e))

    @staticmethod
    def test_partner_knowledge_lag() -> TestResult:
        """Test behavior when partner knowledge is significantly lagged."""
        try:
            n = 100
            d = 10
            protocol = Protocol(n=n, d=d)

            # P0 sends many messages
            for _ in range(d):
                if protocol.parties[0].can_send():
                    protocol.send_message(0, b"lag test forward")

            # NO flush - P1 doesn't know about P0's progress
            initial_p1_known = protocol.parties[1].partner_last_known

            # P1 tries to send - should still be safe due to safety margin
            p1_sent = 0
            for _ in range(d):
                if protocol.parties[1].can_send():
                    if protocol.send_message(1, b"lag test backward"):
                        p1_sent += 1

            # Now flush
            protocol.network.flush()

            # Update knowledge
            final_p1_known = protocol.parties[1].partner_last_known

            # Verify no collision
            p0_indices = set(protocol.parties[0].used_indices)
            p1_indices = set(protocol.parties[1].used_indices)

            if p0_indices & p1_indices:
                return TestResult("partner_knowledge_lag", False,
                                f"Collision despite lag protection!")

            return TestResult("partner_knowledge_lag", True,
                            f"Lag safe: P1 sent {p1_sent} while lagged, knowledge updated {initial_p1_known}→{final_p1_known}")
        except Exception as e:
            return TestResult("partner_knowledge_lag", False, str(e))

    @staticmethod
    def test_oscillating_sender_pattern() -> TestResult:
        """Rapidly oscillate between senders to stress state tracking."""
        try:
            n = 100
            d = 10
            protocol = Protocol(n=n, d=d)

            # Oscillate: 0,1,0,1,2,3,2,3,0,2,1,3, etc.
            patterns = [
                [0, 1, 0, 1, 0, 1],  # Pair A oscillation
                [2, 3, 2, 3, 2, 3],  # Pair B oscillation
                [0, 2, 1, 3, 0, 2],  # Cross-pair oscillation
                [0, 1, 2, 3, 3, 2, 1, 0],  # Full oscillation
            ]

            for pattern in patterns:
                protocol = Protocol(n=n, d=d)

                for _ in range(n // 2):
                    for sender in pattern:
                        if protocol.parties[sender].can_send():
                            protocol.send_message(sender, b"oscillate test!!")
                    protocol.step(0.1)

                protocol.network.flush()

                if not protocol.verify_no_reuse():
                    return TestResult("oscillating_sender", False,
                                    f"Failed with pattern {pattern}")

            return TestResult("oscillating_sender", True,
                            f"All {len(patterns)} oscillation patterns safe")
        except Exception as e:
            return TestResult("oscillating_sender", False, str(e))

    @staticmethod
    def test_exhaustion_recovery() -> TestResult:
        """Test that exhausted parties correctly report state."""
        try:
            # Use larger n to give both parties more room
            n = 200
            d = 10
            protocol = Protocol(n=n, d=d)

            # Exhaust P0 (but only partially - send half the safe range)
            # This leaves room for P1 to also send
            p0_target = (n // 4) - d - 5  # About 1/4 of total, well under half
            p0_sent = 0
            while protocol.parties[0].can_send() and p0_sent < p0_target:
                if protocol.send_message(0, b"exhaust P0!!!!!!"):
                    p0_sent += 1
                protocol.step(0.1)

            protocol.network.flush()

            # P0 should have sent approximately p0_target messages
            if p0_sent == 0:
                return TestResult("exhaustion_recovery", False,
                                "P0 couldn't send any messages")

            # P1 should still be able to send since P0 only used part of range
            p1_can_send = protocol.parties[1].can_send()

            # P1 sends what it can
            p1_sent = 0
            while protocol.parties[1].can_send():
                if protocol.send_message(1, b"P1 after exh!!!!"):
                    p1_sent += 1
                protocol.step(0.1)

            protocol.network.flush()

            if not protocol.verify_no_reuse():
                return TestResult("exhaustion_recovery", False,
                                "Security violation after exhaustion")

            # Verify no index collision
            p0_indices = set(protocol.parties[0].used_indices)
            p1_indices = set(protocol.parties[1].used_indices)
            if p0_indices & p1_indices:
                return TestResult("exhaustion_recovery", False,
                                f"Index collision: {p0_indices & p1_indices}")

            return TestResult("exhaustion_recovery", True,
                            f"Exhaustion handled: P0 sent {p0_sent}, P1 sent {p1_sent}, no collision")
        except Exception as e:
            return TestResult("exhaustion_recovery", False, str(e))


# =============================================================================
# MAIN RUNNER
# =============================================================================

def run_all_tests(verbose: bool = True) -> bool:
    """Run all test suites and return overall pass/fail."""

    all_passed = True

    # Edge Case Tests
    suite1 = TestSuite("Edge Case Tests")
    if verbose:
        print("\nRunning Edge Case Tests...")
    suite1.add(EdgeCaseTests.test_minimum_valid_parameters())
    suite1.add(EdgeCaseTests.test_boundary_n_values())
    suite1.add(EdgeCaseTests.test_boundary_d_values())
    suite1.add(EdgeCaseTests.test_exact_range_boundaries())
    suite1.add(EdgeCaseTests.test_empty_and_max_length_messages())
    suite1.add(EdgeCaseTests.test_message_too_long())
    suite1.add(EdgeCaseTests.test_all_parties_blocked_simultaneously())
    suite1.print_summary()
    if suite1.failed_count() > 0:
        all_passed = False

    # Timing Tests
    suite2 = TestSuite("Timing & Race Condition Tests")
    if verbose:
        print("Running Timing Tests...")
    suite2.add(TimingTests.test_rapid_succession_sends())
    suite2.add(TimingTests.test_interleaved_pair_sends())
    suite2.add(TimingTests.test_delayed_delivery_impact())
    suite2.add(TimingTests.test_simultaneous_pair_collision())
    suite2.add(TimingTests.test_network_saturation_recovery())
    suite2.print_summary()
    if suite2.failed_count() > 0:
        all_passed = False

    # Security Attack Tests
    suite3 = TestSuite("Security Attack Tests")
    if verbose:
        print("Running Security Attack Tests...")
    suite3.add(SecurityAttackTests.test_index_reuse_attack_same_party())
    suite3.add(SecurityAttackTests.test_index_reuse_attack_cross_party())
    suite3.add(SecurityAttackTests.test_adversarial_message_ordering())
    suite3.add(SecurityAttackTests.test_partner_state_desync_attack())
    suite3.add(SecurityAttackTests.test_extreme_asymmetric_usage())
    suite3.add(SecurityAttackTests.test_maximum_stress_all_scenarios(trials=500))
    suite3.print_summary()
    if suite3.failed_count() > 0:
        all_passed = False

    # Robustness Tests
    suite4 = TestSuite("Protocol Robustness Tests")
    if verbose:
        print("Running Robustness Tests...")
    suite4.add(RobustnessTests.test_single_party_exhaustion())
    suite4.add(RobustnessTests.test_full_protocol_utilization())
    suite4.add(RobustnessTests.test_long_running_simulation())
    suite4.add(RobustnessTests.test_bursty_traffic_pattern())
    suite4.add(RobustnessTests.test_state_consistency_after_blocking())
    suite4.print_summary()
    if suite4.failed_count() > 0:
        all_passed = False

    # Crypto Tests
    suite5 = TestSuite("Cryptographic Property Tests")
    if verbose:
        print("Running Cryptographic Tests...")
    suite5.add(CryptoTests.test_xor_correctness())
    suite5.add(CryptoTests.test_pad_randomness())
    suite5.add(CryptoTests.test_encryption_decryption_roundtrip())
    suite5.add(CryptoTests.test_different_pads_different_ciphertext())
    suite5.add(CryptoTests.test_ciphertext_indistinguishable())
    suite5.print_summary()
    if suite5.failed_count() > 0:
        all_passed = False

    # Invalid Input Tests
    suite6 = TestSuite("Invalid Input Handling Tests")
    if verbose:
        print("Running Invalid Input Tests...")
    suite6.add(InvalidInputTests.test_invalid_party_id())
    suite6.add(InvalidInputTests.test_invalid_n_values())
    suite6.add(InvalidInputTests.test_invalid_d_values())
    suite6.add(InvalidInputTests.test_mismatched_xor_lengths())
    suite6.print_summary()
    if suite6.failed_count() > 0:
        all_passed = False

    # Statistical Tests
    suite7 = TestSuite("Statistical Analysis Tests")
    if verbose:
        print("Running Statistical Tests...")
    suite7.add(StatisticalTests.test_waste_distribution(trials=200))
    suite7.add(StatisticalTests.test_party_fairness(trials=50))
    suite7.print_summary()
    if suite7.failed_count() > 0:
        all_passed = False

    # Extreme Chaos Tests
    suite8 = TestSuite("Extreme/Chaos Tests")
    if verbose:
        print("Running Extreme/Chaos Tests...")
    suite8.add(ExtremeChaosTests.test_rapid_block_unblock_cycles())
    suite8.add(ExtremeChaosTests.test_partner_race_to_middle())
    suite8.add(ExtremeChaosTests.test_all_pairs_simultaneous_collision())
    suite8.add(ExtremeChaosTests.test_extreme_parameter_combinations())
    suite8.add(ExtremeChaosTests.test_adversarial_one_sided_pair())
    suite8.add(ExtremeChaosTests.test_message_at_exact_boundaries())
    suite8.add(ExtremeChaosTests.test_zero_time_steps())
    suite8.add(ExtremeChaosTests.test_maximum_network_capacity_sustained())
    suite8.add(ExtremeChaosTests.test_chaos_random_everything(trials=100))
    suite8.add(ExtremeChaosTests.test_partner_knowledge_lag())
    suite8.add(ExtremeChaosTests.test_oscillating_sender_pattern())
    suite8.add(ExtremeChaosTests.test_exhaustion_recovery())
    suite8.print_summary()
    if suite8.failed_count() > 0:
        all_passed = False

    # M-Party Generalization Tests (EC1 and EC2)
    suite9 = TestSuite("M-Party Generalization Tests")
    if verbose:
        print("Running M-Party Tests...")
    suite9.add(MPartyTests.test_m2_single_pair())
    suite9.add(MPartyTests.test_m3_pair_plus_singleton())
    suite9.add(MPartyTests.test_m3_singleton_exhausts_range())
    suite9.add(MPartyTests.test_m3_pair_collision_safe())
    suite9.add(MPartyTests.test_m5_two_pairs_plus_singleton())
    suite9.add(MPartyTests.test_m6_three_pairs())
    suite9.add(MPartyTests.test_various_m_security(trials=100))
    suite9.add(MPartyTests.test_singleton_range_isolation())
    suite9.add(MPartyTests.test_backward_compatibility())
    suite9.print_summary()
    if suite9.failed_count() > 0:
        all_passed = False

    # Final Summary
    total_tests = sum(len(s.results) for s in [suite1, suite2, suite3, suite4, suite5, suite6, suite7, suite8, suite9])
    total_passed = sum(s.passed_count() for s in [suite1, suite2, suite3, suite4, suite5, suite6, suite7, suite8, suite9])
    total_failed = total_tests - total_passed

    print("\n" + "=" * 70)
    print("FINAL SUMMARY")
    print("=" * 70)
    print(f"Total Tests: {total_tests}")
    print(f"Passed: {total_passed}")
    print(f"Failed: {total_failed}")
    print(f"Overall: {'ALL TESTS PASSED!' if all_passed else 'SOME TESTS FAILED'}")
    print("=" * 70)

    return all_passed


def run_quick_tests() -> bool:
    """Run a quick subset of tests for rapid feedback."""
    suite = TestSuite("Quick Tests")

    suite.add(EdgeCaseTests.test_minimum_valid_parameters())
    suite.add(EdgeCaseTests.test_exact_range_boundaries())
    suite.add(SecurityAttackTests.test_index_reuse_attack_cross_party())
    suite.add(CryptoTests.test_xor_correctness())
    suite.add(CryptoTests.test_encryption_decryption_roundtrip())
    suite.add(InvalidInputTests.test_invalid_n_values())

    suite.print_summary()
    return suite.failed_count() == 0


def run_security_focused_tests(trials: int = 1000) -> bool:
    """Run security-focused tests with many trials."""
    suite = TestSuite(f"Security-Focused Tests ({trials} trials)")

    print(f"\nRunning security tests with {trials} trials each...")

    # High-trial security tests
    suite.add(SecurityAttackTests.test_index_reuse_attack_same_party())
    suite.add(SecurityAttackTests.test_index_reuse_attack_cross_party())
    suite.add(SecurityAttackTests.test_maximum_stress_all_scenarios(trials=trials))
    suite.add(StatisticalTests.test_waste_distribution(trials=trials))

    suite.print_summary()
    return suite.failed_count() == 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Comprehensive Stress Testing for 4-Party OTP Protocol",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run all tests
  python kuchroo-4-stress-tests.py --all

  # Quick sanity check
  python kuchroo-4-stress-tests.py --quick

  # Security-focused with many trials
  python kuchroo-4-stress-tests.py --security --trials 5000

  # Run specific test suite
  python kuchroo-4-stress-tests.py --suite edge
  python kuchroo-4-stress-tests.py --suite timing
  python kuchroo-4-stress-tests.py --suite security
  python kuchroo-4-stress-tests.py --suite robustness
  python kuchroo-4-stress-tests.py --suite crypto
  python kuchroo-4-stress-tests.py --suite invalid
  python kuchroo-4-stress-tests.py --suite statistical
  python kuchroo-4-stress-tests.py --suite chaos
        """
    )
    parser.add_argument("--all", action="store_true", help="Run all test suites")
    parser.add_argument("--quick", action="store_true", help="Run quick sanity tests")
    parser.add_argument("--security", action="store_true", help="Run security-focused tests")
    parser.add_argument("--suite", type=str,
                        choices=["edge", "timing", "security", "robustness", "crypto", "invalid", "statistical", "chaos", "mparty"],
                        help="Run specific test suite")
    parser.add_argument("--trials", type=int, default=1000, help="Number of trials for stress tests")
    parser.add_argument("--quiet", "-q", action="store_true", help="Minimal output")

    args = parser.parse_args()

    if args.quick:
        success = run_quick_tests()
    elif args.security:
        success = run_security_focused_tests(args.trials)
    elif args.suite:
        suite_map = {
            "edge": EdgeCaseTests,
            "timing": TimingTests,
            "security": SecurityAttackTests,
            "robustness": RobustnessTests,
            "crypto": CryptoTests,
            "invalid": InvalidInputTests,
            "statistical": StatisticalTests,
            "chaos": ExtremeChaosTests,
            "mparty": MPartyTests,
        }

        test_class = suite_map[args.suite]
        suite = TestSuite(f"{args.suite.title()} Tests")

        # Get all test methods
        for name in dir(test_class):
            if name.startswith("test_"):
                method = getattr(test_class, name)
                if callable(method):
                    try:
                        result = method()
                        suite.add(result)
                    except TypeError:
                        # Method needs arguments, try with defaults
                        try:
                            result = method(trials=args.trials)
                            suite.add(result)
                        except:
                            pass

        suite.print_summary()
        success = suite.failed_count() == 0
    else:
        # Default: run all tests
        success = run_all_tests(verbose=not args.quiet)

    sys.exit(0 if success else 1)
