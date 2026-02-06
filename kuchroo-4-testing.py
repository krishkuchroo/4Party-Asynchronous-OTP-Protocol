"""
Testing and Evaluation for m-Party OTP Protocol

Implements scenarios as specified in project requirements:
- S.1: Single randomly-chosen party sends repeatedly
- S.2: Two randomly-chosen parties alternate randomly
- S.m: All m parties, random selection each turn

Supports any m where 2 ≤ m (generalized from original 4-party protocol).

Author: Krish Kuchroo
Course: Applied Cryptography Spring 2026
"""

import random
import statistics
import sys
from typing import List, Dict, Tuple
from dataclasses import dataclass
import argparse

# Import from protocol file (handle both module import styles)
try:
    from kuchroo_4_protocol import Protocol, Party
except ImportError:
    # Try alternative import (same directory, hyphenated filename)
    import importlib.util
    import os
    spec = importlib.util.spec_from_file_location(
        "kuchroo_4_protocol",
        os.path.join(os.path.dirname(__file__), "kuchroo-4-protocol.py")
    )
    kuchroo_4_protocol = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(kuchroo_4_protocol)
    Protocol = kuchroo_4_protocol.Protocol
    Party = kuchroo_4_protocol.Party


# =============================================================================
# Data Structures
# =============================================================================

@dataclass
class SimulationResult:
    """Results from a single protocol simulation."""
    wasted_pads: int
    messages_sent: int
    messages_per_party: Dict[int, int]
    security_verified: bool
    termination_reason: str
    pads_used_per_group: List[int]  # Pads used per group (pairs or singletons)


# =============================================================================
# Scenario Generator
# =============================================================================

class ScenarioGenerator:
    """Generates message schedules for different test scenarios."""

    @staticmethod
    def _get_pads_per_group(protocol: Protocol) -> List[int]:
        """Get pads used per group from protocol state."""
        m = protocol.m
        num_pairs = m // 2
        has_singleton = (m % 2 == 1)
        total_groups = num_pairs + (1 if has_singleton else 0)

        pads_per_group = []
        for g in range(num_pairs):
            # Pair: sum of both parties' used indices
            p1 = g * 2
            p2 = g * 2 + 1
            pads_per_group.append(
                len(protocol.parties[p1].used_indices) +
                len(protocol.parties[p2].used_indices)
            )

        if has_singleton:
            # Singleton: just their used indices
            singleton_id = m - 1
            pads_per_group.append(len(protocol.parties[singleton_id].used_indices))

        return pads_per_group

    @staticmethod
    def scenario_s1(protocol: Protocol, verbose: bool = False) -> SimulationResult:
        """
        Scenario S.1: Single randomly-chosen party sends repeatedly.

        Only one party (randomly selected) sends messages until it is truly
        exhausted (cannot send even after all in-flight messages are delivered).

        Args:
            protocol: Protocol instance to test
            verbose: Whether to print progress

        Returns:
            SimulationResult with waste statistics
        """
        m = protocol.m
        active_party = random.randint(0, m - 1)
        messages_sent = 0
        messages_per_party = {i: 0 for i in range(m)}

        if verbose:
            print(f"  S.1: Party P{active_party} selected as sole sender")

        while True:
            if protocol.parties[active_party].can_send():
                plaintext = f"S1-Msg-{messages_sent}".encode().ljust(protocol.pad_length, b'\x00')
                if protocol.send_message(active_party, plaintext):
                    messages_sent += 1
                    messages_per_party[active_party] += 1

                # Advance time to deliver messages
                protocol.step(0.1)
            else:
                # Party cannot currently send - flush network and check again
                protocol.network.flush()

                # After flush, check if party can now send
                if not protocol.parties[active_party].can_send():
                    # Truly exhausted
                    break

        termination = f"P{active_party} exhausted (safety condition)"

        return SimulationResult(
            wasted_pads=protocol.get_wasted_pads(),
            messages_sent=messages_sent,
            messages_per_party=messages_per_party,
            security_verified=protocol.verify_no_reuse(),
            termination_reason=termination,
            pads_used_per_group=ScenarioGenerator._get_pads_per_group(protocol)
        )

    @staticmethod
    def scenario_s2(protocol: Protocol, verbose: bool = False) -> SimulationResult:
        """
        Scenario S.2: Two randomly-chosen parties send, alternating randomly.

        Two parties (randomly selected) take turns sending messages. The decision
        of who sends next is random. Ends when both parties are truly exhausted
        (not just temporarily blocked by in-flight messages).

        Args:
            protocol: Protocol instance to test
            verbose: Whether to print progress

        Returns:
            SimulationResult with waste statistics
        """
        m = protocol.m
        active_parties = random.sample(range(m), min(2, m))
        messages_sent = 0
        messages_per_party = {i: 0 for i in range(m)}

        if verbose:
            print(f"  S.2: Parties P{active_parties[0]} and P{active_parties[1]} selected")

        while True:
            # Check if any active party can send
            sendable = [p for p in active_parties if protocol.parties[p].can_send()]

            if sendable:
                # Randomly pick from parties that CAN send
                sender = random.choice(sendable)
                plaintext = f"S2-Msg-{messages_sent}".encode().ljust(protocol.pad_length, b'\x00')

                if protocol.send_message(sender, plaintext):
                    messages_sent += 1
                    messages_per_party[sender] += 1

                # Advance time
                protocol.step(0.1)
            else:
                # No party can currently send - flush network and check again
                protocol.network.flush()

                # After flush, check if any party can now send
                sendable_after_flush = [p for p in active_parties if protocol.parties[p].can_send()]
                if not sendable_after_flush:
                    # Truly exhausted - no party can send even after all messages delivered
                    break

                # Some party can now send, continue the loop

        termination = f"Both P{active_parties[0]} and P{active_parties[1]} exhausted"

        return SimulationResult(
            wasted_pads=protocol.get_wasted_pads(),
            messages_sent=messages_sent,
            messages_per_party=messages_per_party,
            security_verified=protocol.verify_no_reuse(),
            termination_reason=termination,
            pads_used_per_group=ScenarioGenerator._get_pads_per_group(protocol)
        )

    @staticmethod
    def scenario_s4(protocol: Protocol, verbose: bool = False) -> SimulationResult:
        """
        Scenario S.4/S.m: All m parties send, random selection each turn.

        All m parties participate. Each turn, a random party is selected
        from those who can send. Ends when all parties are truly exhausted
        (not just temporarily blocked by in-flight messages).

        Args:
            protocol: Protocol instance to test
            verbose: Whether to print progress

        Returns:
            SimulationResult with waste statistics
        """
        m = protocol.m
        messages_sent = 0
        messages_per_party = {i: 0 for i in range(m)}

        if verbose:
            print(f"  S.m: All {m} parties participating")

        while True:
            # Check which parties can send
            sendable = [p for p in range(m) if protocol.parties[p].can_send()]

            if sendable:
                # Randomly pick from parties that CAN send
                sender = random.choice(sendable)
                plaintext = f"Sm-Msg-{messages_sent}".encode().ljust(protocol.pad_length, b'\x00')

                if protocol.send_message(sender, plaintext):
                    messages_sent += 1
                    messages_per_party[sender] += 1

                # Advance time
                protocol.step(0.1)
            else:
                # No party can currently send - flush network and check again
                protocol.network.flush()

                # After flush, check if any party can now send
                sendable_after_flush = protocol.get_sendable_parties()
                if not sendable_after_flush:
                    # Truly exhausted - no party can send even after all messages delivered
                    break

                # Some party can now send, continue the loop

        termination = "All parties exhausted"

        return SimulationResult(
            wasted_pads=protocol.get_wasted_pads(),
            messages_sent=messages_sent,
            messages_per_party=messages_per_party,
            security_verified=protocol.verify_no_reuse(),
            termination_reason=termination,
            pads_used_per_group=ScenarioGenerator._get_pads_per_group(protocol)
        )

    # Alias for backward compatibility
    scenario_sm = scenario_s4


# =============================================================================
# Evaluator Class
# =============================================================================

class Evaluator:
    """Runs evaluations across multiple trials and collects statistics."""

    def __init__(self, n: int, d: int, m: int = 4, trials: int = 1000):
        """
        Initialize evaluator.

        Args:
            n: Number of pads
            d: Maximum undelivered messages
            m: Number of parties (default 4)
            trials: Number of trials per scenario
        """
        self.n = n
        self.d = d
        self.m = m
        self.trials = trials

    def run_scenario(self, scenario_name: str, verbose: bool = False) -> Dict:
        """
        Run a scenario multiple times and collect statistics.

        Args:
            scenario_name: "S.1", "S.2", "S.4", or "S.m"
            verbose: Whether to print progress

        Returns:
            Dictionary with statistical results
        """
        results = []
        security_failures = 0

        scenario_func = {
            "S.1": ScenarioGenerator.scenario_s1,
            "S.2": ScenarioGenerator.scenario_s2,
            "S.4": ScenarioGenerator.scenario_s4,
            "S.m": ScenarioGenerator.scenario_sm
        }[scenario_name]

        for trial in range(self.trials):
            if verbose and trial % 100 == 0:
                print(f"    Trial {trial}/{self.trials}...")

            protocol = Protocol(n=self.n, d=self.d, m=self.m)
            result = scenario_func(protocol, verbose=False)
            results.append(result.wasted_pads)

            if not result.security_verified:
                security_failures += 1
                if verbose:
                    print(f"    WARNING: Security failure in trial {trial}!")

        return {
            "scenario": scenario_name,
            "trials": self.trials,
            "n": self.n,
            "d": self.d,
            "m": self.m,
            "average_waste": statistics.mean(results),
            "std_dev": statistics.stdev(results) if len(results) > 1 else 0,
            "min_waste": min(results),
            "max_waste": max(results),
            "median_waste": statistics.median(results),
            "security_failures": security_failures,
            "theoretical_worst": self.theoretical_worst(scenario_name),
            "naive_waste": self.naive_protocol_waste(scenario_name)
        }

    def theoretical_worst(self, scenario: str) -> int:
        """
        Calculate theoretical worst-case waste for our protocol.

        For m parties:
        - num_pairs = m // 2
        - has_singleton = (m % 2 == 1)
        - Each pair can waste up to d at collision point
        - Singletons use all their indices (no waste from safety margin)

        Args:
            scenario: Scenario name

        Returns:
            Maximum possible waste
        """
        num_pairs = self.m // 2
        has_singleton = (self.m % 2 == 1)
        total_groups = num_pairs + (1 if has_singleton else 0)
        indices_per_group = self.n // total_groups

        if scenario == "S.1":
            # Single party sends: uses their group's indices - d (if paired)
            # Wastes d in their group + all other groups unused
            if has_singleton:
                # Worst case: sender is in a pair, wastes d + all other groups
                return (total_groups - 1) * indices_per_group + self.d
            else:
                # All groups are pairs
                return (total_groups - 1) * indices_per_group + self.d
        elif scenario == "S.2":
            # Two parties send
            # Worst case: both from same pair
            return (total_groups - 1) * indices_per_group + self.d
        else:  # S.4 / S.m
            # All m parties send
            # Worst case: each pair wastes d indices at collision point
            # Singletons waste nothing (no safety margin needed)
            return num_pairs * self.d

    def naive_protocol_waste(self, scenario: str) -> int:
        """
        Calculate expected waste under naive n/m split protocol.

        In the naive protocol, each party gets exactly n/m pads.
        This is a STATIC allocation - no sharing between parties.

        Args:
            scenario: Scenario name

        Returns:
            Expected waste under naive protocol
        """
        pads_per_party = self.n // self.m

        if scenario == "S.1":
            # Only one party sends: that party uses n/m, other (m-1) parties' pads wasted
            # Waste = (m-1) * n/m
            return (self.m - 1) * pads_per_party
        elif scenario == "S.2":
            # Two parties send: each uses n/m, other (m-2) parties' pads wasted
            # Waste = (m-2) * n/m
            return max(0, (self.m - 2) * pads_per_party)
        else:  # S.4 / S.m
            # All m parties send: each party can use all their n/m pads
            # Under ANY scheduling (random or adversarial), eventually all n pads get used
            # Waste = 0 (this is where naive protocol excels)
            #
            # Note: Our protocol has (m/2)*d worst-case waste in S.m due to safety margins,
            # but we gain flexibility: in S.1 and S.2, parties can use MORE than n/m
            # pads because they share within groups. This is the fundamental trade-off:
            # - Naive: fixed allocation, 0 waste when all send, high waste when few send
            # - Ours: dynamic sharing within groups, small waste in all scenarios
            return 0

    def run_all_scenarios(self, verbose: bool = True) -> List[Dict]:
        """
        Run all scenarios and return results.

        Args:
            verbose: Whether to print progress

        Returns:
            List of result dictionaries
        """
        results = []
        # Use S.m instead of S.4 for the "all parties" scenario
        for scenario in ["S.1", "S.2", "S.m"]:
            if verbose:
                print(f"Running {scenario} with m={self.m}...")
            results.append(self.run_scenario(scenario, verbose=verbose))
        return results

    def print_report(self, results: List[Dict]) -> None:
        """Print formatted evaluation report."""
        print("\n" + "=" * 70)
        print("PAIRED BIDIRECTIONAL PROTOCOL EVALUATION REPORT")
        print("=" * 70)
        print(f"Parameters: n={self.n}, d={self.d}, m={self.m}")
        print(f"Trials per scenario: {self.trials}")
        print("=" * 70)

        for r in results:
            print(f"\n{r['scenario']} Results:")
            print("-" * 50)
            print(f"  Average wasted pads:    {r['average_waste']:.2f}")
            print(f"  Standard deviation:     {r['std_dev']:.2f}")
            print(f"  Minimum waste:          {r['min_waste']}")
            print(f"  Maximum waste:          {r['max_waste']}")
            print(f"  Median waste:           {r['median_waste']}")
            print(f"  Our worst-case bound:   {r['theoretical_worst']}")
            print(f"  Naive protocol waste:   {r['naive_waste']}")
            print(f"  Security failures:      {r['security_failures']}")

        print("\n" + "=" * 70)
        print(f"COMPARISON TO NAIVE PROTOCOL (n/{self.m} split)")
        print("=" * 70)
        for r in results:
            naive = r['naive_waste']
            actual = r['average_waste']
            if naive > 0:
                improvement = ((naive - actual) / naive * 100)
                print(f"{r['scenario']}: {improvement:+.1f}% {'better' if improvement > 0 else 'worse'} than naive")
                print(f"        Naive wastes {naive}, ours wastes {actual:.1f} on average")
            else:
                print(f"{r['scenario']}: Naive waste is 0 (best case), ours: {actual:.1f}")

        print("\n" + "=" * 70)
        print("SUMMARY")
        print("=" * 70)
        all_secure = all(r['security_failures'] == 0 for r in results)
        print(f"Security: {'PASSED - No pad reuse detected' if all_secure else 'FAILED - Pad reuse detected!'}")
        print(f"Best scenario for our protocol: S.m (all {self.m} parties balanced)")
        print(f"Worst scenario: S.1 (single party sends)")
        print("=" * 70 + "\n")


# =============================================================================
# Security Verifier
# =============================================================================

class SecurityVerifier:
    """Verifies security properties of the protocol."""

    @staticmethod
    def verify_no_index_reuse(n: int, d: int, m: int = 4, trials: int = 10000,
                               verbose: bool = True) -> Tuple[bool, str]:
        """
        Exhaustively test that no index is ever reused.

        Args:
            n: Number of pads
            d: Delay parameter
            m: Number of parties
            trials: Number of random trials
            verbose: Whether to print progress

        Returns:
            (passed, message)
        """
        if verbose:
            print(f"Running security verification: {trials} trials (m={m})...")

        for trial in range(trials):
            if verbose and trial % 1000 == 0 and trial > 0:
                print(f"  Progress: {trial}/{trials} trials completed...")

            protocol = Protocol(n=n, d=d, m=m)

            # Random message schedule with high variability
            for _ in range(n):  # Try to send up to n messages
                sender = random.randint(0, m - 1)
                if protocol.parties[sender].can_send():
                    protocol.send_message(sender, b"security test!!")

                # Random time steps
                if random.random() < 0.3:
                    protocol.step(random.uniform(0.1, 0.5))

            protocol.network.flush()

            if not protocol.verify_no_reuse():
                return False, f"Index reuse detected in trial {trial}"

        return True, f"Passed {trials} trials with no index reuse"

    @staticmethod
    def verify_waste_bounds(n: int, d: int, m: int = 4, trials: int = 1000,
                            verbose: bool = True) -> Tuple[bool, str]:
        """
        Verify that waste never exceeds theoretical bounds.

        Args:
            n: Number of pads
            d: Delay parameter
            m: Number of parties
            trials: Number of trials
            verbose: Whether to print progress

        Returns:
            (passed, message)
        """
        if verbose:
            print(f"Running waste bound verification: {trials} trials (m={m})...")

        # Calculate theoretical maximum waste for m parties
        num_pairs = m // 2
        has_singleton = (m % 2 == 1)
        total_groups = num_pairs + (1 if has_singleton else 0)
        indices_per_group = n // total_groups

        # Single party worst case: all other groups unused + d in their group
        max_allowed = (total_groups - 1) * indices_per_group + d + 10

        for trial in range(trials):
            if verbose and trial % 200 == 0 and trial > 0:
                print(f"  Progress: {trial}/{trials} trials completed...")

            protocol = Protocol(n=n, d=d, m=m)

            # Worst-case schedule: single party sends
            active = random.randint(0, m - 1)
            while protocol.parties[active].can_send():
                protocol.send_message(active, b"bound test!!!!!")
                protocol.step(0.1)

            protocol.network.flush()
            waste = protocol.get_wasted_pads()

            if waste > max_allowed:
                return False, f"Waste {waste} exceeds bound {max_allowed} in trial {trial}"

        return True, f"Passed {trials} trials, waste always <= {max_allowed}"

    @staticmethod
    def verify_group_isolation(n: int, d: int, m: int = 4, trials: int = 1000,
                               verbose: bool = True) -> Tuple[bool, str]:
        """
        Verify that groups (pairs/singletons) use completely disjoint index ranges.

        Args:
            n: Number of pads
            d: Delay parameter
            m: Number of parties
            trials: Number of trials
            verbose: Whether to print progress

        Returns:
            (passed, message)
        """
        if verbose:
            print(f"Running group isolation verification: {trials} trials (m={m})...")

        # Compute group ranges
        num_pairs = m // 2
        has_singleton = (m % 2 == 1)
        total_groups = num_pairs + (1 if has_singleton else 0)
        indices_per_group = n // total_groups

        group_ranges = []
        for g in range(total_groups):
            start = g * indices_per_group
            end = start + indices_per_group - 1 if g < total_groups - 1 else n - 1
            group_ranges.append(set(range(start, end + 1)))

        for trial in range(trials):
            protocol = Protocol(n=n, d=d, m=m)

            # Random sends
            for _ in range(n // 2):
                sender = random.randint(0, m - 1)
                if protocol.parties[sender].can_send():
                    protocol.send_message(sender, b"isolation test!")
                protocol.step(0.1)

            protocol.network.flush()

            # Check each party uses only their group's range
            for party_id in range(m):
                party = protocol.parties[party_id]
                group_id = party.group_id
                allowed_range = group_ranges[group_id]

                for idx in party.used_indices:
                    if idx not in allowed_range:
                        return False, f"P{party_id} used index {idx} outside group {group_id} range"

        return True, f"Passed {trials} trials, groups correctly isolated"

    # Alias for backward compatibility
    verify_pair_isolation = verify_group_isolation

    @staticmethod
    def verify_adversarial_bounds(n: int, d: int, m: int = 4, verbose: bool = True) -> Tuple[bool, Dict]:
        """
        Test waste bounds under adversarial (worst-case) scheduling.

        This method tests specific adversarial schedules designed to maximize waste,
        then verifies the waste matches the theoretical bounds.

        For m parties:
        - num_pairs = m // 2
        - has_singleton = (m % 2 == 1)
        - Each pair can waste up to d at collision point
        - Singletons don't waste from safety margins

        Args:
            n: Number of pads
            d: Delay parameter
            m: Number of parties
            verbose: Whether to print detailed analysis

        Returns:
            (passed, results_dict) where results_dict contains detailed metrics
        """
        results = {}
        num_pairs = m // 2
        has_singleton = (m % 2 == 1)
        total_groups = num_pairs + (1 if has_singleton else 0)
        indices_per_group = n // total_groups

        if verbose:
            print(f"Running adversarial schedule analysis (m={m})...")
            print("-" * 50)

        # ==========================
        # ADVERSARIAL S.1: Single sender maximizes waste
        # ==========================
        protocol = Protocol(n=n, d=d, m=m)

        # P0 (forward party) sends until exhausted
        messages_sent = 0
        test_msg = b"adversarial!".ljust(16, b'\x00')
        while protocol.parties[0].can_send():
            if protocol.send_message(0, test_msg):
                messages_sent += 1
            protocol.step(0.1)
        protocol.network.flush()

        # Continue after flush
        while protocol.parties[0].can_send():
            if protocol.send_message(0, test_msg):
                messages_sent += 1
            protocol.step(0.1)
        protocol.network.flush()

        s1_waste = protocol.get_wasted_pads()
        # Theoretical: all other groups unused + d in sender's group
        s1_theoretical = (total_groups - 1) * indices_per_group + d
        s1_passed = s1_waste <= s1_theoretical + 2

        results["S.1_adversarial"] = {
            "waste": s1_waste,
            "theoretical_max": s1_theoretical,
            "messages_sent": messages_sent,
            "passed": s1_passed
        }

        if verbose:
            print(f"\nS.1 Adversarial (single sender P0):")
            print(f"  Messages sent:      {messages_sent}")
            print(f"  Actual waste:       {s1_waste}")
            print(f"  Theoretical bound:  {s1_theoretical}")
            print(f"  Status:            {'PASS' if s1_passed else 'FAIL'}")

        # ==========================
        # ADVERSARIAL S.m: Collision schedule
        # ==========================
        protocol = Protocol(n=n, d=d, m=m)

        # Alternate between parties to force collision at midpoint
        messages_sent = 0
        round_count = 0
        test_msg_sm = b"adversarial!".ljust(16, b'\x00')

        # Build pair orders for alternating sends
        pair_orders = []
        for g in range(num_pairs):
            pair_orders.append([g * 2, g * 2 + 1])

        while True:
            any_sent = False

            # Alternate within each pair to force collision
            for pair_order in pair_orders:
                sender = pair_order[round_count % 2]
                if protocol.parties[sender].can_send():
                    if protocol.send_message(sender, test_msg_sm):
                        messages_sent += 1
                        any_sent = True

            # Singleton always tries to send (no partner to collide with)
            if has_singleton:
                singleton_id = m - 1
                if protocol.parties[singleton_id].can_send():
                    if protocol.send_message(singleton_id, test_msg_sm):
                        messages_sent += 1
                        any_sent = True

            protocol.step(0.1)
            round_count += 1

            if not any_sent:
                protocol.network.flush()
                sendable = [p for p in range(m) if protocol.parties[p].can_send()]
                if not sendable:
                    break

        sm_waste = protocol.get_wasted_pads()
        # Theoretical: each pair wastes d at collision, singletons waste nothing
        sm_theoretical = num_pairs * d
        sm_passed = sm_waste <= sm_theoretical + 4

        results["S.m_adversarial"] = {
            "waste": sm_waste,
            "theoretical_max": sm_theoretical,
            "messages_sent": messages_sent,
            "passed": sm_passed
        }

        if verbose:
            print(f"\nS.m Adversarial (alternating collision, m={m}):")
            print(f"  Messages sent:      {messages_sent}")
            print(f"  Actual waste:       {sm_waste}")
            print(f"  Theoretical bound:  {sm_theoretical} ({num_pairs}*d)")
            print(f"  Status:            {'PASS' if sm_passed else 'FAIL'}")

        # ==========================
        # Summary
        # ==========================
        all_passed = s1_passed and sm_passed
        results["all_passed"] = all_passed

        if verbose:
            print("\n" + "-" * 50)
            print(f"Overall adversarial bound verification: {'PASSED' if all_passed else 'FAILED'}")

        return all_passed, results


# =============================================================================
# Detailed Analysis Functions
# =============================================================================

def run_detailed_analysis(n: int, d: int, m: int = 4, trials: int = 100) -> None:
    """Run detailed analysis with per-trial statistics."""
    print("\n" + "=" * 70)
    print(f"DETAILED ANALYSIS (m={m})")
    print("=" * 70)

    num_pairs = m // 2
    has_singleton = (m % 2 == 1)
    total_groups = num_pairs + (1 if has_singleton else 0)
    indices_per_group = n // total_groups

    for scenario in ["S.1", "S.2", "S.m"]:
        print(f"\n{scenario} Detailed Breakdown:")
        print("-" * 50)

        scenario_func = {
            "S.1": ScenarioGenerator.scenario_s1,
            "S.2": ScenarioGenerator.scenario_s2,
            "S.m": ScenarioGenerator.scenario_sm
        }[scenario]

        waste_distribution = {}
        group_usage = []

        for trial in range(trials):
            protocol = Protocol(n=n, d=d, m=m)
            result = scenario_func(protocol, verbose=False)

            waste = result.wasted_pads
            waste_distribution[waste] = waste_distribution.get(waste, 0) + 1
            group_usage.append(result.pads_used_per_group)

        # Show distribution
        sorted_waste = sorted(waste_distribution.keys())
        print(f"  Waste distribution (top 5):")
        for w in sorted_waste[:5]:
            count = waste_distribution[w]
            pct = count / trials * 100
            print(f"    {w} pads wasted: {count} trials ({pct:.1f}%)")

        # Group usage analysis
        print(f"\n  Average pads used per group:")
        for g in range(total_groups):
            avg_usage = sum(p[g] for p in group_usage if g < len(p)) / trials
            if g < num_pairs:
                p1, p2 = g * 2, g * 2 + 1
                print(f"    Group {g} (P{p1},P{p2}): {avg_usage:.1f} / {indices_per_group}")
            else:
                singleton_id = m - 1
                print(f"    Group {g} (P{singleton_id} singleton): {avg_usage:.1f} / {indices_per_group}")


# =============================================================================
# Main Entry Point
# =============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="m-Party OTP Protocol Testing and Evaluation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run all test scenarios (default m=4)
  python kuchroo-4-testing.py --pads 1000 --delay 10 --trials 1000

  # Run with 3 parties
  python kuchroo-4-testing.py --parties 3 --pads 900 --delay 10

  # Run specific scenario
  python kuchroo-4-testing.py --scenario S.1 --trials 500

  # Verify security property
  python kuchroo-4-testing.py --verify-security --trials 10000

  # Verify waste bounds
  python kuchroo-4-testing.py --verify-bounds --pads 1000 --delay 10

  # Run all verifications
  python kuchroo-4-testing.py --verify-all

  # Detailed analysis
  python kuchroo-4-testing.py --detailed --trials 100

  # Test with 5 parties
  python kuchroo-4-testing.py --parties 5 --verify-all
        """
    )
    parser.add_argument("--scenario", "-s", type=str, default="all",
                        choices=["S.1", "S.2", "S.4", "S.m", "all"],
                        help="Scenario to run (default: all). S.4 and S.m are equivalent.")
    parser.add_argument("--pads", "-n", type=int, default=1000,
                        help="Number of pads (n) (default: 1000)")
    parser.add_argument("--delay", "-d", type=int, default=10,
                        help="Max undelivered messages (d) (default: 10)")
    parser.add_argument("--parties", "-m", type=int, default=4,
                        help="Number of parties (m), must be >= 2 (default: 4)")
    parser.add_argument("--trials", "-t", type=int, default=1000,
                        help="Number of trials per scenario (default: 1000)")
    parser.add_argument("--verify-security", action="store_true",
                        help="Run security verification tests (no pad reuse)")
    parser.add_argument("--verify-bounds", action="store_true",
                        help="Run waste bound verification tests")
    parser.add_argument("--verify-isolation", action="store_true",
                        help="Run group isolation verification tests")
    parser.add_argument("--verify-adversarial", action="store_true",
                        help="Run adversarial worst-case bound analysis")
    parser.add_argument("--verify-all", action="store_true",
                        help="Run all verification tests")
    parser.add_argument("--detailed", action="store_true",
                        help="Run detailed analysis with distributions")
    parser.add_argument("--quiet", "-q", action="store_true",
                        help="Minimal output")

    args = parser.parse_args()

    # Validate parties
    if args.parties < 2:
        print(f"Error: --parties must be >= 2, got {args.parties}")
        sys.exit(1)

    # Calculate group structure for validation
    m = args.parties
    num_pairs = m // 2
    has_singleton = (m % 2 == 1)
    total_groups = num_pairs + (1 if has_singleton else 0)

    # Validate n is divisible by total groups
    if args.pads % total_groups != 0:
        print(f"Error: --pads ({args.pads}) must be divisible by number of groups ({total_groups})")
        print(f"       For m={m}, there are {num_pairs} pairs + {1 if has_singleton else 0} singleton = {total_groups} groups")
        sys.exit(1)

    indices_per_group = args.pads // total_groups
    if args.delay >= indices_per_group - 1:
        print(f"Error: --delay must be < indices_per_group - 1 = {indices_per_group - 1}, got {args.delay}")
        sys.exit(1)

    verbose = not args.quiet

    # Handle verification modes
    if args.verify_all:
        args.verify_security = True
        args.verify_bounds = True
        args.verify_isolation = True
        args.verify_adversarial = True

    if args.verify_security:
        print("\n" + "=" * 70)
        print(f"SECURITY VERIFICATION: No Index Reuse (m={args.parties})")
        print("=" * 70)
        verifier = SecurityVerifier()
        passed, msg = verifier.verify_no_index_reuse(
            args.pads, args.delay, m=args.parties, trials=args.trials, verbose=verbose
        )
        status = "PASSED" if passed else "FAILED"
        print(f"\nResult: {status}")
        print(f"  {msg}")

        if not passed:
            sys.exit(1)

    if args.verify_bounds:
        print("\n" + "=" * 70)
        print(f"WASTE BOUND VERIFICATION (m={args.parties})")
        print("=" * 70)
        verifier = SecurityVerifier()
        passed, msg = verifier.verify_waste_bounds(
            args.pads, args.delay, m=args.parties, trials=args.trials, verbose=verbose
        )
        status = "PASSED" if passed else "FAILED"
        print(f"\nResult: {status}")
        print(f"  {msg}")

        if not passed:
            sys.exit(1)

    if args.verify_isolation:
        print("\n" + "=" * 70)
        print(f"GROUP ISOLATION VERIFICATION (m={args.parties})")
        print("=" * 70)
        verifier = SecurityVerifier()
        passed, msg = verifier.verify_group_isolation(
            args.pads, args.delay, m=args.parties, trials=args.trials, verbose=verbose
        )
        status = "PASSED" if passed else "FAILED"
        print(f"\nResult: {status}")
        print(f"  {msg}")

        if not passed:
            sys.exit(1)

    if args.verify_adversarial:
        print("\n" + "=" * 70)
        print(f"ADVERSARIAL WASTE BOUND ANALYSIS (m={args.parties})")
        print("=" * 70)
        verifier = SecurityVerifier()
        passed, results = verifier.verify_adversarial_bounds(
            args.pads, args.delay, m=args.parties, verbose=verbose
        )
        status = "PASSED" if passed else "FAILED"
        print(f"\nOverall Result: {status}")

        if not passed:
            sys.exit(1)

    # If only running verification, exit here
    if args.verify_security or args.verify_bounds or args.verify_isolation or args.verify_adversarial:
        if not (args.scenario != "all" or args.detailed):
            print("\nAll verifications completed successfully!")
            sys.exit(0)

    # Run detailed analysis if requested
    if args.detailed:
        run_detailed_analysis(args.pads, args.delay, m=args.parties, trials=args.trials)

    # Run scenario evaluation
    if not (args.verify_security or args.verify_bounds or args.verify_isolation) or args.scenario != "all":
        evaluator = Evaluator(n=args.pads, d=args.delay, m=args.parties, trials=args.trials)

        if args.scenario == "all":
            results = evaluator.run_all_scenarios(verbose=verbose)
        else:
            # Map S.4 to S.m for consistency
            scenario = args.scenario if args.scenario != "S.4" else "S.m"
            if verbose:
                print(f"Running scenario {scenario} with m={args.parties}...")
            results = [evaluator.run_scenario(scenario, verbose=verbose)]

        evaluator.print_report(results)


if __name__ == "__main__":
    main()
