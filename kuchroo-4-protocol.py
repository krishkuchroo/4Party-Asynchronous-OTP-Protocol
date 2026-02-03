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
    Represents a single party in the 4-party OTP protocol.

    Each party maintains:
    - Their next pad index to use
    - Their pair partner's last known index
    - Direction of index movement (+1 or -1)
    - The shared pad sequence

    Party assignments:
    - P0: Pair A, Forward, range [0, n/2-1]
    - P1: Pair A, Backward, range [0, n/2-1]
    - P2: Pair B, Forward, range [n/2, n-1]
    - P3: Pair B, Backward, range [n/2, n-1]
    """

    def __init__(self, party_id: int, n: int, d: int, pads: bytes):
        """
        Initialize a party.

        Args:
            party_id: 0, 1, 2, or 3
            n: Total number of pads
            d: Maximum undelivered messages (delay parameter)
            pads: Shared pad sequence (n * L bytes where L is pad length)
        """
        if party_id not in (0, 1, 2, 3):
            raise ValueError(f"party_id must be 0, 1, 2, or 3, got {party_id}")
        if n < 4:
            raise ValueError(f"n must be at least 4, got {n}")
        if d < 0:
            raise ValueError(f"d must be non-negative, got {d}")
        if d >= n // 2 - 1:
            raise ValueError(f"d must be < n/2 - 1 for full operability, got d={d}, n/2-1={n//2-1}")

        self.id = party_id
        self.n = n
        self.d = d
        self.pads = pads
        self.pad_length = len(pads) // n

        # Determine pair and direction
        # Pair 0: P0 and P1; Pair 1: P2 and P3
        self.pair = party_id // 2
        # Even party IDs are forward, odd are backward
        self.is_forward = (party_id % 2 == 0)
        # Partner is the other party in the same pair
        self.partner_id = party_id ^ 1  # XOR with 1 to toggle last bit

        # Calculate index boundaries for this pair
        if self.pair == 0:  # Pair A: indices [0, n/2-1]
            self.range_start = 0
            self.range_end = n // 2 - 1
        else:  # Pair B: indices [n/2, n-1]
            self.range_start = n // 2
            self.range_end = n - 1

        # Initialize next_index and partner_last_known based on direction
        if self.is_forward:
            # Forward party starts at beginning of range
            self.next_index = self.range_start
            # Assume partner (backward) hasn't used any pads yet
            # Sentinel value: one past the end of the range
            self.partner_last_known = self.range_end + 1
        else:
            # Backward party starts at end of range
            self.next_index = self.range_end
            # Assume partner (forward) hasn't used any pads yet
            # Sentinel value: one before the start of the range
            self.partner_last_known = self.range_start - 1

        # Tracking for statistics and verification
        self.messages_sent = 0
        self.messages_received = 0
        self.used_indices: List[int] = []

    def can_send(self) -> bool:
        """
        Check if this party can securely send a message.

        Safety conditions:
        - Forward party: next_index < partner_last_known - d
        - Backward party: next_index > partner_last_known + d

        The safety margin d accounts for up to d messages that may be
        in-flight from our partner that we haven't received yet.

        Returns:
            True if safety condition is satisfied, False otherwise
        """
        if self.is_forward:
            # Forward: ensure we haven't caught up to partner (within d)
            # We need at least d+1 indices between us and partner's known position
            return self.next_index < self.partner_last_known - self.d
        else:
            # Backward: ensure we haven't caught up to partner (within d)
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

        # Update partner state ONLY if message is from pair partner
        if message.sender_id == self.partner_id:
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
        if self.is_forward:
            # Forward party can send until next_index >= partner_last_known - d
            remaining = self.partner_last_known - self.d - self.next_index
        else:
            # Backward party can send until next_index <= partner_last_known + d
            remaining = self.next_index - self.partner_last_known - self.d

        return max(0, remaining)

    def get_state(self) -> Dict:
        """Get current party state for debugging/statistics."""
        return {
            "id": self.id,
            "pair": self.pair,
            "is_forward": self.is_forward,
            "partner_id": self.partner_id,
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
    Orchestrates the 4-party OTP communication protocol.

    Provides high-level interface for running simulations and tests.
    """

    def __init__(self, n: int, d: int, pad_length: int = 16):
        """
        Initialize the protocol.

        Args:
            n: Number of pads in shared sequence (must be even)
            d: Maximum undelivered messages
            pad_length: Length of each pad in bytes (default 16)
        """
        if n % 2 != 0:
            raise ValueError(f"n must be even, got {n}")
        if d < 0:
            raise ValueError(f"d must be non-negative, got {d}")
        if d >= n // 2 - 1:
            raise ValueError(f"d must be < n/2 - 1, got d={d}, n/2-1={n//2-1}")

        self.n = n
        self.d = d
        self.pad_length = pad_length
        self.m = 4  # Number of parties

        # Generate shared pad sequence
        self.pads = generate_pads(n, pad_length)

        # Initialize parties
        self.parties = [
            Party(i, n, d, self.pads) for i in range(4)
        ]

        # Initialize network
        self.network = Network(d, self.parties)

        # Track all used indices globally for verification
        self._global_used_indices: Set[int] = set()

    def send_message(self, sender_id: int, plaintext: bytes) -> bool:
        """
        Have a party send a message.

        Args:
            sender_id: Which party is sending (0-3)
            plaintext: Message content

        Returns:
            True if message was sent, False if party cannot send
        """
        if sender_id < 0 or sender_id > 3:
            raise ValueError(f"sender_id must be 0-3, got {sender_id}")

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

        # Calculate waste per pair
        pair_a_used = len(self.parties[0].used_indices) + len(self.parties[1].used_indices)
        pair_b_used = len(self.parties[2].used_indices) + len(self.parties[3].used_indices)

        return {
            "n": self.n,
            "d": self.d,
            "m": self.m,
            "total_messages_sent": total_sent,
            "total_messages_received": total_received,
            "total_pads_used": len(self._global_used_indices),
            "wasted_pads": self.get_wasted_pads(),
            "security_verified": self.verify_no_reuse(),
            "pair_a_pads_used": pair_a_used,
            "pair_b_pads_used": pair_b_used,
            "pair_a_waste": self.n // 2 - pair_a_used,
            "pair_b_waste": self.n // 2 - pair_b_used,
            "network_stats": self.network.get_statistics(),
            "party_stats": party_stats
        }

    def any_can_send(self) -> bool:
        """Check if any party can still send."""
        return any(p.can_send() for p in self.parties)

    def get_sendable_parties(self) -> List[int]:
        """Get list of party IDs that can currently send."""
        return [p.id for p in self.parties if p.can_send()]


# =============================================================================
# Command-Line Interface
# =============================================================================

def run_demo(n: int = 1000, d: int = 10):
    """Run a simple demonstration of the protocol."""
    print(f"\n{'='*60}")
    print("4-PARTY OTP PROTOCOL DEMONSTRATION")
    print(f"{'='*60}")
    print(f"Parameters: n={n}, d={d}, m=4")
    print(f"Pad length: 16 bytes")
    print(f"{'='*60}\n")

    # Initialize protocol
    protocol = Protocol(n=n, d=d)

    print("Party Configuration:")
    print("-" * 40)
    for party in protocol.parties:
        direction = "Forward" if party.is_forward else "Backward"
        print(f"  P{party.id}: Pair {chr(65 + party.pair)}, {direction}, "
              f"range [{party.range_start}, {party.range_end}]")
    print()

    # Demo: simulate several rounds of messaging
    print("Simulation: Random messaging for 50 rounds")
    print("-" * 40)

    for round_num in range(50):
        # Pick a random party to try to send
        sender_id = random.randint(0, 3)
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
    print(f"  Pair A pads used: {stats['pair_a_pads_used']} / {n//2}")
    print(f"  Pair B pads used: {stats['pair_b_pads_used']} / {n//2}")
    print(f"  Security verified: {stats['security_verified']}")
    print()

    print("Per-Party Statistics:")
    print("-" * 40)
    for ps in stats['party_stats']:
        print(f"  P{ps['id']}: sent={ps['messages_sent']}, "
              f"remaining_capacity={ps['remaining_capacity']}, "
              f"can_send={ps['can_send']}")

    print(f"\n{'='*60}")
    print("DEMO COMPLETE")
    print(f"{'='*60}\n")

    return protocol


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="4-Party OTP Protocol Demonstration",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python kuchroo-4-protocol.py --demo
  python kuchroo-4-protocol.py --demo --pads 1000 --delay 10
  python kuchroo-4-protocol.py --pads 500 --delay 5
        """
    )
    parser.add_argument("--pads", "-n", type=int, default=1000,
                        help="Number of pads (n), must be even (default: 1000)")
    parser.add_argument("--delay", "-d", type=int, default=10,
                        help="Max undelivered messages (d) (default: 10)")
    parser.add_argument("--demo", action="store_true",
                        help="Run interactive demo")

    args = parser.parse_args()

    # Validate arguments
    if args.pads % 2 != 0:
        print(f"Error: --pads must be even, got {args.pads}")
        exit(1)
    if args.delay >= args.pads // 2 - 1:
        print(f"Error: --delay must be < pads/2 - 1 = {args.pads // 2 - 1}, got {args.delay}")
        exit(1)

    if args.demo:
        run_demo(n=args.pads, d=args.delay)
    else:
        # Just show configuration
        print(f"Protocol initialized with n={args.pads}, d={args.delay}")
        print("Use --demo flag to run demonstration")
        print("Or import this module and use Protocol class directly")
