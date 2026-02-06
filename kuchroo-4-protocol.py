"""
4-Party Asynchronous Communication with Perfect Secrecy
Based on Paired Bidirectional Index Allocation

This protocol implements a 4-party one-time pad communication system where:
- Parties are partitioned into 2 pairs: (P0,P1) and (P2,P3)
- Each pair shares half the pad sequence
- Within each pair, one party moves forward, the other backward
- Safety conditions ensure no pad is ever reused

Author: Krish Kuchroo
Course: Applied Cryptography Spring 2026

=============================================================================
RUNTIME COMPLEXITY ANALYSIS
=============================================================================

Let n = total pads, d = max in-flight messages, L = pad length in bytes.

Party Operations:
- can_send():        O(1) - integer comparison only
- send():            O(L) - XOR of L bytes for encryption
- receive():         O(L) - XOR of L bytes for decryption, O(1) state update
- remaining_capacity(): O(1) - arithmetic only

Network Operations:
- send():            O(1) - append to deque, check length
- tick():            O(d) worst case to check all d in-flight messages
                     O(m*L) for m messages delivered (multicast XOR)
- flush():           O(d*m*L) to deliver all d messages to m parties

Protocol Operations:
- send_message():    O(L) - dominated by Party.send() XOR operation
- step():            O(d + m*L) - delegates to Network.tick()
- get_wasted_pads(): O(1) - set size lookup
- verify_no_reuse(): O(u^2) where u = indices used (set intersection)

Space Complexity:
- Party:             O(n*L) for pads, O(u) for used_indices set
- Network:           O(d*L) for in-flight messages
- Protocol:          O(4*n*L) for all party pads + O(u) global index tracking

For typical parameters (n=1000, d=10, L=16):
- Single send: ~16 byte XOR operations = microseconds
- Full simulation: ~1000 sends = milliseconds
=============================================================================
"""

import secrets
import time
import random
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Tuple, Set
from collections import deque


# =============================================================================
# Data Structures
# =============================================================================

@dataclass
class Message:
    """Represents an encrypted message in the network."""
    sender_id: int
    pad_index: int
    ciphertext: bytes
    timestamp: float
    delivery_time: float = 0.0  # When this message should be delivered


@dataclass
class PartyConfig:
    """Configuration for a single party in the m-party protocol."""
    party_id: int
    group_id: int           # Which pair/group this party belongs to
    range_start: int        # Start of index range (inclusive)
    range_end: int          # End of index range (inclusive)
    is_forward: bool        # Direction of index movement
    partner_id: Optional[int]  # Partner in same group (None for singleton)
    is_singleton: bool      # True if this party has no partner


def create_protocol_config(m: int, n: int) -> List[PartyConfig]:
    """
    Create party configurations for m parties sharing n pads.

    Strategy:
    - Even m: m/2 bidirectional pairs
    - Odd m: (m-1)/2 pairs + 1 singleton

    Each pair shares a range bidirectionally (forward + backward).
    Singleton gets exclusive range (unidirectional, no partner).

    Args:
        m: Number of parties (must be >= 2)
        n: Number of pads

    Returns:
        List of PartyConfig objects for each party
    """
    if m < 2:
        raise ValueError(f"m must be >= 2, got {m}")

    num_pairs = m // 2
    has_singleton = (m % 2 == 1)
    total_groups = num_pairs + (1 if has_singleton else 0)

    # Calculate indices per group
    # Each pair shares its indices; singleton gets exclusive range
    indices_per_group = n // total_groups

    configs = []
    current_index = 0

    # Configure bidirectional pairs
    for pair_id in range(num_pairs):
        pair_start = current_index
        pair_end = current_index + indices_per_group - 1

        # Forward party (even-numbered in pair)
        forward_id = pair_id * 2
        configs.append(PartyConfig(
            party_id=forward_id,
            group_id=pair_id,
            range_start=pair_start,
            range_end=pair_end,
            is_forward=True,
            partner_id=forward_id + 1,
            is_singleton=False
        ))

        # Backward party (odd-numbered in pair)
        backward_id = pair_id * 2 + 1
        configs.append(PartyConfig(
            party_id=backward_id,
            group_id=pair_id,
            range_start=pair_start,
            range_end=pair_end,
            is_forward=False,
            partner_id=forward_id,
            is_singleton=False
        ))

        current_index = pair_end + 1

    # Configure singleton (if odd m)
    if has_singleton:
        singleton_id = m - 1
        configs.append(PartyConfig(
            party_id=singleton_id,
            group_id=num_pairs,  # Singleton gets its own group
            range_start=current_index,
            range_end=n - 1,  # Gets remaining indices
            is_forward=True,  # Singleton always moves forward
            partner_id=None,
            is_singleton=True
        ))

    # Sort by party_id for consistent ordering
    configs.sort(key=lambda c: c.party_id)

    return configs


# =============================================================================
# Utility Functions
# =============================================================================

def xor_bytes(a: bytes, b: bytes) -> bytes:
    """XOR two byte sequences of equal length."""
    if len(a) != len(b):
        raise ValueError(f"Byte sequences must have equal length: {len(a)} vs {len(b)}")
    return bytes(x ^ y for x, y in zip(a, b))


def generate_pads(n: int, pad_length: int) -> bytes:
    """Generate n cryptographically random pads."""
    return secrets.token_bytes(n * pad_length)


# =============================================================================
# Party Class
# =============================================================================

class Party:
    """
    Represents a single party in the m-party OTP protocol.

    Each party maintains:
    - Their next pad index to use
    - Their pair partner's last known index (if paired)
    - Direction of index movement (+1 or -1)
    - The shared pad sequence

    For m=4 (default):
    - P0: Pair A, Forward, range [0, n/2-1]
    - P1: Pair A, Backward, range [0, n/2-1]
    - P2: Pair B, Forward, range [n/2, n-1]
    - P3: Pair B, Backward, range [n/2, n-1]

    For odd m, the last party is a singleton with no partner.
    """

    def __init__(self, config_or_id, n: int, d: int, pads: bytes):
        """
        Initialize a party.

        Args:
            config_or_id: Either a PartyConfig object or party_id (int) for backward compatibility
            n: Total number of pads
            d: Maximum undelivered messages (delay parameter)
            pads: Shared pad sequence (n * L bytes where L is pad length)
        """
        if d < 0:
            raise ValueError(f"d must be non-negative, got {d}")

        self.n = n
        self.d = d
        self.pads = pads
        self.pad_length = len(pads) // n

        # Handle both config-based and legacy initialization
        if isinstance(config_or_id, PartyConfig):
            config = config_or_id
            self.id = config.party_id
            self.group_id = config.group_id
            self.is_forward = config.is_forward
            self.partner_id = config.partner_id
            self.is_singleton = config.is_singleton
            self.range_start = config.range_start
            self.range_end = config.range_end
            # Keep 'pair' as alias for backward compatibility
            self.pair = config.group_id
        else:
            # Legacy initialization (m=4 only)
            party_id = config_or_id
            if party_id not in (0, 1, 2, 3):
                raise ValueError(f"party_id must be 0, 1, 2, or 3, got {party_id}")
            if n < 4:
                raise ValueError(f"n must be at least 4, got {n}")
            if d >= n // 2 - 1:
                raise ValueError(f"d must be < n/2 - 1 for full operability, got d={d}, n/2-1={n//2-1}")

            self.id = party_id
            self.pair = party_id // 2
            self.group_id = self.pair
            self.is_forward = (party_id % 2 == 0)
            self.partner_id = party_id ^ 1
            self.is_singleton = False

            if self.pair == 0:
                self.range_start = 0
                self.range_end = n // 2 - 1
            else:
                self.range_start = n // 2
                self.range_end = n - 1

        # Initialize next_index and partner_last_known based on singleton/direction
        if self.is_singleton:
            # Singleton: starts at beginning, no partner tracking needed
            self.next_index = self.range_start
            self.partner_last_known = None
        elif self.is_forward:
            self.next_index = self.range_start
            self.partner_last_known = self.range_end + 1  # Sentinel
        else:
            self.next_index = self.range_end
            self.partner_last_known = self.range_start - 1  # Sentinel

        # Tracking for statistics and verification
        self.messages_sent = 0
        self.messages_received = 0
        self.used_indices: List[int] = []

    def can_send(self) -> bool:
        """
        Check if this party can securely send a message.

        For paired parties:
        - Forward party: next_index < partner_last_known - d
        - Backward party: next_index > partner_last_known + d

        For singleton parties:
        - Can send until range is exhausted (no safety margin needed)

        Returns:
            True if safety condition is satisfied, False otherwise
        """
        # Check range boundaries first
        if self.is_forward:
            if self.next_index > self.range_end:
                return False
        else:
            if self.next_index < self.range_start:
                return False

        # Singleton: no partner constraint, just range check (done above)
        if self.is_singleton:
            return True

        # Paired party: check safety margin from partner
        if self.is_forward:
            return self.next_index < self.partner_last_known - self.d
        else:
            return self.next_index > self.partner_last_known + self.d

    def send(self, plaintext: bytes) -> Optional[Message]:
        """
        Encrypt and prepare a message for sending.

        Args:
            plaintext: The message to encrypt (must be <= pad length)

        Returns:
            Message object if send is allowed, None otherwise
        """
        if not self.can_send():
            return None

        # Ensure plaintext fits in one pad
        if len(plaintext) > self.pad_length:
            raise ValueError(f"Plaintext length {len(plaintext)} exceeds pad length {self.pad_length}")

        # Pad plaintext to full pad length if necessary
        if len(plaintext) < self.pad_length:
            plaintext = plaintext.ljust(self.pad_length, b'\x00')

        # Get the pad at current index
        pad_start = self.next_index * self.pad_length
        pad = self.pads[pad_start:pad_start + self.pad_length]

        # XOR encrypt
        ciphertext = xor_bytes(plaintext, pad)

        # Record the index we're using
        used_index = self.next_index
        self.used_indices.append(used_index)
        self.messages_sent += 1

        # Advance to next index
        if self.is_forward:
            self.next_index += 1
        else:
            self.next_index -= 1

        return Message(
            sender_id=self.id,
            pad_index=used_index,
            ciphertext=ciphertext,
            timestamp=time.time()
        )

    def receive(self, message: Message) -> bytes:
        """
        Receive and decrypt a message, updating state if from pair partner.

        Args:
            message: The received message

        Returns:
            Decrypted plaintext
        """
        # Decrypt using the pad at the message's index
        pad_start = message.pad_index * self.pad_length
        pad = self.pads[pad_start:pad_start + self.pad_length]
        plaintext = xor_bytes(message.ciphertext, pad)

        self.messages_received += 1

        # Update partner state ONLY if:
        # 1. Not a singleton (has a partner)
        # 2. Message is from our partner
        if not self.is_singleton and message.sender_id == self.partner_id:
            if self.is_forward:
                # I'm forward, my partner (backward) uses decreasing indices
                # Track the LOWEST index they've used
                self.partner_last_known = min(self.partner_last_known, message.pad_index)
            else:
                # I'm backward, my partner (forward) uses increasing indices
                # Track the HIGHEST index they've used
                self.partner_last_known = max(self.partner_last_known, message.pad_index)

        return plaintext

    def remaining_capacity(self) -> int:
        """
        Calculate how many more messages this party can send.

        This is a conservative estimate based on current knowledge.

        Returns:
            Number of remaining sendable messages (lower bound)
        """
        # Singleton: remaining indices in range
        if self.is_singleton:
            if self.is_forward:
                return max(0, self.range_end - self.next_index + 1)
            else:
                return max(0, self.next_index - self.range_start + 1)

        # Paired party: account for safety margin
        if self.is_forward:
            remaining = self.partner_last_known - self.d - self.next_index
        else:
            remaining = self.next_index - self.partner_last_known - self.d

        return max(0, remaining)

    def get_state(self) -> Dict:
        """Get current party state for debugging/statistics."""
        return {
            "id": self.id,
            "group_id": self.group_id,
            "pair": self.pair,  # Backward compatibility alias
            "is_forward": self.is_forward,
            "is_singleton": self.is_singleton,
            "partner_id": self.partner_id,
            "range_start": self.range_start,
            "range_end": self.range_end,
            "next_index": self.next_index,
            "partner_last_known": self.partner_last_known,
            "messages_sent": self.messages_sent,
            "messages_received": self.messages_received,
            "can_send": self.can_send(),
            "remaining_capacity": self.remaining_capacity(),
            "used_indices": self.used_indices.copy()
        }


# =============================================================================
# Network Class
# =============================================================================

class Network:
    """
    Simulates an asynchronous network with bounded delays.

    Messages are held in a buffer and delivered after random delays,
    respecting the constraint that at most d messages are in-flight.

    The network implements multicast: when a message is delivered,
    all parties except the sender receive it.
    """

    def __init__(self, d: int, parties: List[Party], max_delay: float = 1.0):
        """
        Initialize network simulation.

        Args:
            d: Maximum in-flight messages
            parties: List of all Party objects
            max_delay: Maximum delay for message delivery (in simulation time units)
        """
        self.d = d
        self.parties = parties
        self.max_delay = max_delay
        self.in_flight: deque = deque()  # Messages awaiting delivery
        self.current_time: float = 0.0
        self.delivered_count = 0
        self.total_sent = 0

    def send(self, message: Message) -> bool:
        """
        Accept a message for delivery.

        Args:
            message: Message to send

        Returns:
            True if accepted, False if network is at capacity
        """
        if len(self.in_flight) >= self.d:
            return False

        # Assign a random delivery time
        delay = random.uniform(0.1, self.max_delay)
        message.delivery_time = self.current_time + delay

        self.in_flight.append(message)
        self.total_sent += 1
        return True

    def tick(self, time_delta: float = 0.1) -> List[Tuple[int, bytes]]:
        """
        Advance time and deliver any ready messages.

        Args:
            time_delta: Amount of time to advance

        Returns:
            List of (recipient_id, plaintext) for delivered messages
        """
        self.current_time += time_delta
        delivered = []

        # Check which messages are ready for delivery
        remaining = deque()
        for message in self.in_flight:
            if message.delivery_time <= self.current_time:
                # Deliver to all parties except sender (multicast)
                for party in self.parties:
                    if party.id != message.sender_id:
                        plaintext = party.receive(message)
                        delivered.append((party.id, plaintext))
                self.delivered_count += 1
            else:
                remaining.append(message)

        self.in_flight = remaining
        return delivered

    def flush(self) -> List[Tuple[int, bytes]]:
        """
        Force delivery of all in-flight messages.

        Returns:
            List of all delivered (recipient_id, plaintext) tuples
        """
        all_delivered = []
        while self.in_flight:
            # Jump time forward to deliver next message
            if self.in_flight:
                next_delivery = min(m.delivery_time for m in self.in_flight)
                self.current_time = next_delivery + 0.001
            delivered = self.tick(0)
            all_delivered.extend(delivered)
        return all_delivered

    def get_in_flight_count(self) -> int:
        """Get number of messages currently in flight."""
        return len(self.in_flight)

    def get_statistics(self) -> Dict:
        """Get network statistics."""
        return {
            "total_sent": self.total_sent,
            "delivered_count": self.delivered_count,
            "in_flight": len(self.in_flight),
            "current_time": self.current_time
        }


# =============================================================================
# Protocol Class
# =============================================================================

class Protocol:
    """
    Orchestrates the m-party OTP communication protocol.

    Supports any number of parties m where 2 <= m < n/d.
    - Even m: Uses m/2 bidirectional pairs
    - Odd m: Uses (m-1)/2 pairs + 1 singleton

    Provides high-level interface for running simulations and tests.
    """

    def __init__(self, n: int, d: int, m: int = 4, pad_length: int = 16):
        """
        Initialize the protocol.

        Args:
            n: Number of pads in shared sequence
            d: Maximum undelivered messages
            m: Number of parties (default 4 for backward compatibility)
            pad_length: Length of each pad in bytes (default 16)
        """
        # Validate m
        if m < 2:
            raise ValueError(f"m must be >= 2, got {m}")
        if d < 0:
            raise ValueError(f"d must be non-negative, got {d}")

        # Calculate number of groups
        num_pairs = m // 2
        has_singleton = (m % 2 == 1)
        total_groups = num_pairs + (1 if has_singleton else 0)

        # Validate n is sufficient for the number of groups
        if n < total_groups * 2:
            raise ValueError(f"n must be >= {total_groups * 2} for m={m} parties, got {n}")

        # Validate d constraint: d must be less than (range_size - 1) for bidirectional operation
        # Original m=4 constraint: d < n/2 - 1 where n/2 is indices per pair
        indices_per_group = n // total_groups
        if num_pairs > 0 and d >= indices_per_group - 1:
            raise ValueError(
                f"d must be < n/{total_groups} - 1 = {indices_per_group - 1} for m={m}, got d={d}"
            )

        self.n = n
        self.d = d
        self.m = m
        self.pad_length = pad_length

        # Store configuration info
        self.num_pairs = num_pairs
        self.has_singleton = has_singleton

        # Generate shared pad sequence
        self.pads = generate_pads(n, pad_length)

        # Create party configurations
        self._party_configs = create_protocol_config(m, n)

        # Initialize parties from configurations
        self.parties = [
            Party(config, n, d, self.pads) for config in self._party_configs
        ]

        # Initialize network
        self.network = Network(d, self.parties)

        # Track all used indices globally for verification
        self._global_used_indices: Set[int] = set()

    def send_message(self, sender_id: int, plaintext: bytes) -> bool:
        """
        Have a party send a message.

        Args:
            sender_id: Which party is sending (0 to m-1)
            plaintext: Message content

        Returns:
            True if message was sent, False if party cannot send
        """
        if sender_id < 0 or sender_id >= self.m:
            raise ValueError(f"sender_id must be 0-{self.m-1}, got {sender_id}")

        party = self.parties[sender_id]

        # Check party can send
        if not party.can_send():
            return False

        # Check network has capacity BEFORE consuming a pad index
        # This ensures we respect the d-message in-flight limit
        if len(self.network.in_flight) >= self.d:
            return False  # Network at capacity, reject send

        message = party.send(plaintext)
        if message is None:
            return False

        # Track globally
        self._global_used_indices.add(message.pad_index)

        # Submit to network (guaranteed to succeed since we checked capacity above)
        self.network.send(message)

        return True

    def step(self, time_delta: float = 0.1) -> List[Tuple[int, bytes]]:
        """
        Advance the simulation by one time step.

        Args:
            time_delta: Amount of time to advance

        Returns:
            List of delivered messages as (recipient_id, plaintext)
        """
        return self.network.tick(time_delta)

    def get_wasted_pads(self) -> int:
        """
        Calculate number of wasted (unused) pads.

        Returns:
            n - number of pads that were used
        """
        total_used = len(self._global_used_indices)
        return self.n - total_used

    def verify_no_reuse(self) -> bool:
        """
        Verify that no pad index was used twice.

        Checks both globally and per-party.

        Returns:
            True if perfect secrecy maintained, False otherwise
        """
        # Collect all used indices from all parties
        all_indices = []
        for party in self.parties:
            all_indices.extend(party.used_indices)

        # Check for duplicates
        if len(all_indices) != len(set(all_indices)):
            return False

        # Cross-check with global tracking
        if len(all_indices) != len(self._global_used_indices):
            return False

        return True

    def get_statistics(self) -> Dict:
        """
        Get current protocol statistics.

        Returns:
            Dictionary with usage statistics per party and overall
        """
        party_stats = [party.get_state() for party in self.parties]

        total_sent = sum(p.messages_sent for p in self.parties)
        total_received = sum(p.messages_received for p in self.parties)

        # Calculate usage per group (generalized for any m)
        group_stats = {}
        for party in self.parties:
            gid = party.group_id
            if gid not in group_stats:
                group_stats[gid] = {
                    'used': 0,
                    'range_start': party.range_start,
                    'range_end': party.range_end,
                    'range_size': party.range_end - party.range_start + 1,
                    'parties': [],
                    'is_singleton': party.is_singleton
                }
            group_stats[gid]['used'] += len(party.used_indices)
            group_stats[gid]['parties'].append(party.id)

        # Build group summary list
        group_summary = []
        for gid in sorted(group_stats.keys()):
            g = group_stats[gid]
            group_summary.append({
                'group_id': gid,
                'parties': g['parties'],
                'is_singleton': g['is_singleton'],
                'pads_used': g['used'],
                'range_size': g['range_size'],
                'waste': g['range_size'] - g['used']
            })

        # Backward compatibility: include pair_a/pair_b stats if m=4
        result = {
            "n": self.n,
            "d": self.d,
            "m": self.m,
            "num_pairs": self.num_pairs,
            "has_singleton": self.has_singleton,
            "total_messages_sent": total_sent,
            "total_messages_received": total_received,
            "total_pads_used": len(self._global_used_indices),
            "wasted_pads": self.get_wasted_pads(),
            "security_verified": self.verify_no_reuse(),
            "group_stats": group_summary,
            "network_stats": self.network.get_statistics(),
            "party_stats": party_stats
        }

        # Add backward-compatible pair stats for m=4
        if self.m == 4:
            pair_a_used = len(self.parties[0].used_indices) + len(self.parties[1].used_indices)
            pair_b_used = len(self.parties[2].used_indices) + len(self.parties[3].used_indices)
            result["pair_a_pads_used"] = pair_a_used
            result["pair_b_pads_used"] = pair_b_used
            result["pair_a_waste"] = self.n // 2 - pair_a_used
            result["pair_b_waste"] = self.n // 2 - pair_b_used

        return result

    def any_can_send(self) -> bool:
        """Check if any party can still send."""
        return any(p.can_send() for p in self.parties)

    def get_sendable_parties(self) -> List[int]:
        """Get list of party IDs that can currently send."""
        return [p.id for p in self.parties if p.can_send()]


# =============================================================================
# Command-Line Interface
# =============================================================================

def run_demo(n: int = 1000, d: int = 10, m: int = 4):
    """Run a simple demonstration of the protocol."""
    print(f"\n{'='*60}")
    print(f"{m}-PARTY OTP PROTOCOL DEMONSTRATION")
    print(f"{'='*60}")
    print(f"Parameters: n={n}, d={d}, m={m}")
    print(f"Pad length: 16 bytes")
    print(f"{'='*60}\n")

    # Initialize protocol
    protocol = Protocol(n=n, d=d, m=m)

    print("Party Configuration:")
    print("-" * 40)
    for party in protocol.parties:
        if party.is_singleton:
            role = "Singleton"
            partner_str = "no partner"
        else:
            role = "Forward" if party.is_forward else "Backward"
            partner_str = f"partner P{party.partner_id}"
        print(f"  P{party.id}: Group {party.group_id}, {role}, "
              f"range [{party.range_start}, {party.range_end}], {partner_str}")
    print()

    # Demo: simulate several rounds of messaging
    print(f"Simulation: Random messaging for 50 rounds")
    print("-" * 40)

    for round_num in range(50):
        # Pick a random party to try to send
        sender_id = random.randint(0, m - 1)
        party = protocol.parties[sender_id]

        if party.can_send():
            msg = f"Msg {round_num} from P{sender_id}".encode()
            if protocol.send_message(sender_id, msg):
                if round_num < 10:  # Only print first 10
                    print(f"  Round {round_num}: P{sender_id} sent message using pad index {party.used_indices[-1]}")

        # Advance time and deliver messages
        protocol.step(0.2)

    # Flush remaining messages
    protocol.network.flush()

    print(f"  ... (rounds 10-49 omitted)")
    print()

    # Print statistics
    stats = protocol.get_statistics()
    print("Final Statistics:")
    print("-" * 40)
    print(f"  Total messages sent: {stats['total_messages_sent']}")
    print(f"  Total pads used: {stats['total_pads_used']}")
    print(f"  Wasted pads: {stats['wasted_pads']}")

    # Print group stats
    print(f"\n  Group Statistics:")
    for g in stats['group_stats']:
        group_type = "singleton" if g['is_singleton'] else "pair"
        parties_str = ", ".join(f"P{p}" for p in g['parties'])
        print(f"    Group {g['group_id']} ({group_type}): {parties_str}")
        print(f"      Pads used: {g['pads_used']} / {g['range_size']}, waste: {g['waste']}")

    print(f"\n  Security verified: {stats['security_verified']}")
    print()

    print("Per-Party Statistics:")
    print("-" * 40)
    for ps in stats['party_stats']:
        singleton_str = " (singleton)" if ps['is_singleton'] else ""
        print(f"  P{ps['id']}{singleton_str}: sent={ps['messages_sent']}, "
              f"remaining_capacity={ps['remaining_capacity']}, "
              f"can_send={ps['can_send']}")

    print(f"\n{'='*60}")
    print("DEMO COMPLETE")
    print(f"{'='*60}\n")

    return protocol


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="m-Party OTP Protocol Demonstration",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python kuchroo-4-protocol.py --demo
  python kuchroo-4-protocol.py --demo --pads 1000 --delay 10
  python kuchroo-4-protocol.py --demo --parties 3 --pads 99 --delay 5
  python kuchroo-4-protocol.py --demo --parties 5 --pads 100 --delay 5
  python kuchroo-4-protocol.py --pads 500 --delay 5
        """
    )
    parser.add_argument("--pads", "-n", type=int, default=1000,
                        help="Number of pads (n) (default: 1000)")
    parser.add_argument("--delay", "-d", type=int, default=10,
                        help="Max undelivered messages (d) (default: 10)")
    parser.add_argument("--parties", "-m", type=int, default=4,
                        help="Number of parties (m), must be >= 2 (default: 4)")
    parser.add_argument("--demo", action="store_true",
                        help="Run interactive demo")

    args = parser.parse_args()

    # Validate arguments
    if args.parties < 2:
        print(f"Error: --parties must be >= 2, got {args.parties}")
        exit(1)

    num_pairs = args.parties // 2
    has_singleton = args.parties % 2 == 1
    total_groups = num_pairs + (1 if has_singleton else 0)

    if args.pads < total_groups * 2:
        print(f"Error: --pads must be >= {total_groups * 2} for {args.parties} parties, got {args.pads}")
        exit(1)

    indices_per_group = args.pads // total_groups
    if num_pairs > 0 and args.delay >= indices_per_group - 1:
        print(f"Error: --delay must be < {indices_per_group - 1} for m={args.parties}, got {args.delay}")
        exit(1)

    if args.demo:
        run_demo(n=args.pads, d=args.delay, m=args.parties)
    else:
        # Just show configuration
        print(f"Protocol initialized with n={args.pads}, d={args.delay}, m={args.parties}")
        print("Use --demo flag to run demonstration")
        print("Or import this module and use Protocol class directly")
