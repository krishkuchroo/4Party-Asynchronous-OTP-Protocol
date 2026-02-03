# 4-Party Asynchronous OTP Protocol - Complete Documentation

**Author**: Krish Kuchroo
**Course**: Applied Cryptography Spring 2026

---

## Table of Contents

1. [Introduction](#introduction)
2. [Problem Statement](#problem-statement)
3. [Protocol Design](#protocol-design)
4. [Implementation Details](#implementation-details)
5. [Security Analysis](#security-analysis)
6. [Testing Framework](#testing-framework)
7. [Usage Guide](#usage-guide)
8. [Performance Analysis](#performance-analysis)

---

## Introduction

### What is a One-Time Pad (OTP)?

A One-Time Pad is a cryptographic technique that provides **perfect secrecy** - meaning the ciphertext reveals absolutely no information about the plaintext. This is achieved by:

1. Using a truly random key (the "pad")
2. Making the key at least as long as the message
3. Never reusing any portion of the key

The encryption is simple XOR: `ciphertext = plaintext XOR pad`

### Why is This Project Important?

Traditional OTP works great for two parties, but scaling to multiple parties introduces challenges:

- How do you share pads among 4 parties?
- How do you prevent pad reuse in asynchronous communication?
- How do you minimize wasted pad material?

This project solves these problems with a novel "Paired Bidirectional Index Allocation" protocol.

---

## Problem Statement

### The Challenge

We have 4 parties (P0, P1, P2, P3) who want to communicate securely using pre-shared random pads. The constraints are:

1. **Asynchronous delivery**: Messages arrive with unpredictable delays (up to some maximum `d`)
2. **Perfect secrecy**: No pad index can ever be used twice
3. **Efficiency**: Minimize wasted pad material
4. **Bounded delays**: At most `d` messages can be in-flight at once

### Naive Solutions and Their Problems

**Solution 1: Give each party 25% of pads**
- Simple but wasteful
- If only one party sends, 75% of pads are wasted

**Solution 2: First-come-first-served**
- Requires synchronization
- Risk of collision in asynchronous setting

**Our Solution**: Paired Bidirectional Index Allocation

---

## Protocol Design

### Core Idea

The protocol divides the 4 parties into 2 pairs:

```
Pair A: P0 and P1 share indices [0, n/2)
Pair B: P2 and P3 share indices [n/2, n)
```

Within each pair, partners move through indices in **opposite directions**:

```
P0: Forward  (0 -> 1 -> 2 -> ...)
P1: Backward (n/2-1 -> n/2-2 -> n/2-3 -> ...)

P2: Forward  (n/2 -> n/2+1 -> n/2+2 -> ...)
P3: Backward (n-1 -> n-2 -> n-3 -> ...)
```

### Why This Works

Imagine a number line for Pair A:

```
[0] [1] [2] [3] ... [n/2-3] [n/2-2] [n/2-1]
 P0 -->                           <-- P1
```

- P0 starts at 0 and moves right
- P1 starts at n/2-1 and moves left
- They can never collide as long as they maintain distance

### Safety Conditions

To prevent collision with asynchronous delays, we maintain a safety buffer:

**For forward party (P0 or P2):**
```
next_index < partner_last_known - d
```

**For backward party (P1 or P3):**
```
next_index > partner_last_known + d
```

Where `d` is the maximum number of undelivered messages.

### Visual Example

```
Pair A indices: [0] [1] [2] [3] [4] [5] [6] [7] [8] [9]

Initial state (d=2):
P0 at index 0, P1 at index 9

P0 sends (uses 0): [X] [1] [2] [3] [4] [5] [6] [7] [8] [9]
                    ^P0                              ^P1

P1 sends (uses 9): [X] [1] [2] [3] [4] [5] [6] [7] [8] [X]
                    ^P0                              ^P1

P0 sends (uses 1): [X] [X] [2] [3] [4] [5] [6] [7] [8] [X]
                        ^P0                          ^P1

... and so on, meeting in the middle
```

---

## Implementation Details

### Runtime Complexity

Let `n` = total pads, `d` = max in-flight messages, `L` = pad length in bytes.

**Party Operations:**

- `can_send()`: O(1) - integer comparison only
- `send()`: O(L) - XOR of L bytes for encryption
- `receive()`: O(L) - XOR of L bytes for decryption, O(1) state update
- `remaining_capacity()`: O(1) - arithmetic only

**Network Operations:**

- `send()`: O(1) - append to deque, check length
- `tick()`: O(d) worst case to check all d in-flight messages, O(m*L) for m messages delivered
- `flush()`: O(d*m*L) to deliver all d messages to m parties

**Protocol Operations:**

- `send_message()`: O(L) - dominated by Party.send() XOR operation
- `step()`: O(d + m*L) - delegates to Network.tick()
- `get_wasted_pads()`: O(1) - set size lookup
- `verify_no_reuse()`: O(u²) where u = indices used (set intersection)

**Space Complexity:**

- Party: O(n*L) for pads, O(u) for used_indices set
- Network: O(d*L) for in-flight messages
- Protocol: O(4*n*L) for all party pads + O(u) global index tracking

For typical parameters (n=1000, d=10, L=16): single send takes microseconds, full simulation takes milliseconds.

### File Structure

```
kuchroo-4-protocol.py  - Core implementation (692 lines)
kuchroo-4-testing.py   - Testing framework (940 lines)
```

### Key Classes

#### 1. Message (dataclass)

Represents an encrypted message in transit:

```python
@dataclass
class Message:
    sender_id: int          # Which party sent this (0-3)
    pad_index: int          # Which pad index was used
    ciphertext: bytes       # Encrypted content
    timestamp: float        # When it was sent
    delivery_time: float    # When to deliver (set by network simulation)
```

#### 2. Party

Manages a single party's state and operations:

**Attributes:**
- `id`: Party identifier (0, 1, 2, or 3)
- `n`, `d`, `pad_length`: Configuration parameters
- `pair`: Which pair this party belongs to (0 for A, 1 for B)
- `is_forward`: Direction of index movement (even IDs = forward)
- `partner_id`: Partner's ID (computed as `party_id ^ 1`)
- `range_start`, `range_end`: Index bounds for this pair
- `next_index`: Next pad index to use
- `partner_last_known`: Last known index of partner (sentinel values initially)
- `messages_sent`, `messages_received`: Counters
- `used_indices`: History of all used indices

**Key Methods:**

```python
def can_send(self) -> bool:
    """Check if safety conditions allow sending."""
    if self.is_forward:
        return self.next_index < self.partner_last_known - self.d
    else:
        return self.next_index > self.partner_last_known + self.d

def send(self, plaintext: bytes) -> Optional[Message]:
    """Encrypt and send a message."""
    if not self.can_send():
        return None

    pad = self.pads[self.next_index]
    ciphertext = xor_bytes(plaintext, pad)
    msg = Message(self.party_id, self.next_index, ciphertext, time.time())

    self.used_indices.append(self.next_index)
    self.next_index += 1 if self.is_forward else -1

    return msg

def receive(self, message: Message) -> bytes:
    """Decrypt message and update partner state."""
    pad = self.pads[message.pad_index]
    plaintext = xor_bytes(message.ciphertext, pad)

    # Update knowledge of partner's position (only if from pair partner)
    if message.sender_id == self.partner_id:
        # Forward party tracks minimum (LOWEST) index from backward partner
        # Backward party tracks maximum (HIGHEST) index from forward partner
        if self.is_forward:
            self.partner_last_known = min(self.partner_last_known, message.pad_index)
        else:
            self.partner_last_known = max(self.partner_last_known, message.pad_index)

    return plaintext
```

#### 3. Network

Simulates asynchronous message delivery:

```python
class Network:
    def __init__(self, d: int, parties: List[Party], max_delay: float = 1.0):
        self.d = d                    # Max in-flight messages
        self.parties = parties        # List of Party objects
        self.max_delay = max_delay    # Maximum delivery delay
        self.in_flight = deque()      # Messages awaiting delivery
        self.current_time = 0.0       # Simulation time
        self.delivered_count = 0      # Statistics
        self.total_sent = 0           # Statistics

    def send(self, message: Message) -> bool:
        """Queue message with random delay. Returns False if at capacity."""
        if len(self.in_flight) >= self.d:
            return False
        delay = random.uniform(0.1, self.max_delay)
        message.delivery_time = self.current_time + delay
        self.in_flight.append(message)
        self.total_sent += 1
        return True

    def tick(self, time_delta: float = 0.1) -> List[Tuple[int, bytes]]:
        """Advance time and deliver ready messages (multicast to all except sender)."""
        self.current_time += time_delta
        delivered = []
        # Deliver messages whose time has come
        ready = [m for m in self.in_flight if m.delivery_time <= self.current_time]
        for msg in ready:
            self.in_flight.remove(msg)
            for party in self.parties:
                if party.id != msg.sender_id:
                    plaintext = party.receive(msg)
                    delivered.append((party.id, plaintext))
            self.delivered_count += 1
        return delivered

    def flush(self) -> List[Tuple[int, bytes]]:
        """Force delivery of all in-flight messages."""
        # Delivers all remaining messages by advancing time
```

#### 4. Protocol

High-level orchestrator:

```python
class Protocol:
    def __init__(self, n: int, d: int, pad_length: int = 16):
        self.n = n              # Total pads (must be even)
        self.d = d              # Max undelivered messages
        self.m = 4              # Number of parties (fixed)
        self.pad_length = pad_length
        self.pads = generate_pads(n, pad_length)
        self.parties = self._create_parties()
        self.network = Network(d, self.parties)
        self._global_used_indices = set()  # For verification

    def _create_parties(self):
        # All parties share the full pad sequence
        # Each pair has exclusive index range
        return [
            Party(0, self.n, self.d, self.pads),  # Pair A, forward
            Party(1, self.n, self.d, self.pads),  # Pair A, backward
            Party(2, self.n, self.d, self.pads),  # Pair B, forward
            Party(3, self.n, self.d, self.pads),  # Pair B, backward
        ]
```

**Key Methods:**

- `send_message(sender_id, plaintext)`: High-level send interface with global tracking
- `step(time_delta)`: Advance simulation time and deliver messages
- `get_wasted_pads()`: Returns `n - len(_global_used_indices)`
- `verify_no_reuse()`: Security check for pad uniqueness
- `get_statistics()`: Comprehensive protocol statistics
- `any_can_send()`: Check if any party can still send
- `get_sendable_parties()`: Returns list of party IDs that can send

### Encryption Function

The core XOR operation:

```python
def xor_bytes(a: bytes, b: bytes) -> bytes:
    """XOR two byte sequences."""
    return bytes(x ^ y for x, y in zip(a, b))
```

---

## Security Analysis

### Property 1: Perfect Secrecy

The protocol maintains perfect secrecy because:

1. **Truly random pads**: Generated using `secrets.token_bytes()` (cryptographically secure)
2. **One-time use**: Safety conditions mathematically prevent index reuse
3. **XOR encryption**: Information-theoretically secure when key is random and used once

### Property 2: No Index Reuse

**Theorem**: Under the safety conditions, no pad index is ever used twice.

**Proof Sketch**:
- Partners move in opposite directions
- Safety buffer `d` accounts for in-flight messages
- Forward party stops before reaching partner's last known position minus d
- Backward party stops before reaching partner's last known position plus d
- Messages in transit (up to d) cannot cause collision due to buffer

### Property 3: Pair Isolation

- P0 and P1 only use indices [0, n/2)
- P2 and P3 only use indices [n/2, n)
- No cross-contamination between pairs

### Property 4: Bounded Waste

The protocol has provable waste bounds:

| Scenario | Maximum Waste |
|----------|---------------|
| S.1 (single sender) | n/2 + d |
| S.2 (two senders) | n/2 + d |
| S.4 (all four senders) | 2d |

---

## Testing Framework

### Test Scenarios

The testing framework (`kuchroo-4-testing.py`) evaluates three scenarios:

#### S.1: Single Party Sending

```
One randomly chosen party sends repeatedly until blocked.
Tests: Maximum utilization by a single sender
```

#### S.2: Two Parties Alternating

```
Two random parties take turns trying to send.
Tests: Interaction between two active senders
```

#### S.4: All Four Parties Active

```
Random party selected each turn to attempt sending.
Tests: Full protocol utilization
```

### Security Verification

```python
class SecurityVerifier:
    def verify_no_index_reuse(n, d, trials=10000):
        """Run many trials, verify no index used twice."""

    def verify_waste_bounds(n, d, trials=1000):
        """Confirm waste <= theoretical maximum."""

    def verify_pair_isolation(n, d, trials=1000):
        """Verify correct pair assignments."""

    def verify_adversarial_bounds(n, d, verbose=True):
        """Test waste bounds under adversarial (worst-case) scheduling."""
```

The `verify_adversarial_bounds` method includes detailed theoretical analysis:

**S.1 Waste Analysis (Single Sender):**

- Forward party P0 sends until `next_index >= (n/2-1) - d`
- Sends exactly `n/2 - d - 1` messages
- Total waste: `n/2 + d + 1` (pair B unused + safety margin)

**S.4 Waste Analysis (All Four Senders):**

- Parties within each pair "collide" at midpoint
- Gap of ~2d indices around meeting point is unusable
- Total waste: `2d` (d per pair)

### Running Tests

```bash
# Basic test run
python kuchroo-4-testing.py

# Custom parameters
python kuchroo-4-testing.py --pads 1000 --delay 10 --trials 1000

# Specific scenario
python kuchroo-4-testing.py --scenario S.1

# All security verifications
python kuchroo-4-testing.py --verify-all

# Detailed analysis
python kuchroo-4-testing.py --detailed
```

---

## Usage Guide

### Basic Protocol Demo

```bash
python kuchroo-4-protocol.py --demo
```

Output shows:
- Protocol initialization
- Message sending/receiving
- Index usage by each party
- Final statistics

### Custom Parameters

```bash
# Fewer pads, smaller delay buffer
python kuchroo-4-protocol.py --demo --pads 100 --delay 3

# More pads, larger delay buffer
python kuchroo-4-protocol.py --demo --pads 10000 --delay 50
```

### Parameter Constraints

- `n` (pads): Must be even, minimum 4
- `d` (delay): Must be non-negative and less than n/2 - 1
- Relationship: `0 <= d < n/2 - 1` ensures valid operation and that parties can send

### Understanding Output

```
=== Protocol Statistics ===
Party 0: Used 45 indices [0, 1, 2, ..., 44]
Party 1: Used 43 indices [499, 498, 497, ..., 457]
Party 2: Used 41 indices [500, 501, 502, ..., 540]
Party 3: Used 39 indices [999, 998, 997, ..., 961]

Total messages sent: 168
Total pads used: 168
Wasted pads: 832
Utilization: 16.8%
```

---

## Performance Analysis

### Comparison with Naive Protocol

**Naive Protocol**: Each party gets n/4 pads

| Scenario | Naive Waste | Our Protocol Waste | Improvement |
|----------|-------------|-------------------|-------------|
| S.1 | 75% (3n/4) | ~50% (n/2 + d) | 33%+ |
| S.2 | 50% (n/2) | ~50% (n/2 + d) | Similar |
| S.4 | 0% | ~0% (2d) | Similar |

### Why Our Protocol is Better

1. **Dynamic allocation**: Unused capacity in one party benefits its partner
2. **No pre-assignment**: Pads aren't locked to specific parties
3. **Adaptive**: Works well regardless of which parties are active

### Theoretical Analysis

**Best case** (S.4, balanced sending):
- All pads used except 2d safety buffer
- Utilization: (n - 2d) / n

**Worst case** (S.1, single sender):
- One party uses half the pads
- Other half plus safety buffer wasted
- Utilization: n/2 - d / n

---

## Summary

This project implements a sophisticated cryptographic protocol that:

1. **Provides perfect secrecy** through one-time pad encryption
2. **Handles asynchronous communication** with bounded delays
3. **Prevents pad reuse** through mathematical safety conditions
4. **Minimizes waste** compared to naive approaches
5. **Is thoroughly tested** with comprehensive verification

The paired bidirectional approach elegantly solves the multi-party OTP problem while maintaining all security guarantees.

---

## Appendix: Quick Reference

### Command Line Arguments

| Argument | Short | Description | Default |
| -------- | ----- | ----------- | ------- |
| `--pads` | `-n` | Number of pads | 1000 |
| `--delay` | `-d` | Max undelivered messages | 10 |
| `--trials` | `-t` | Number of test trials | 1000 |
| `--scenario` | `-s` | Test scenario | all |
| `--demo` | | Run demonstration | |
| `--verify-security` | | Verify no pad reuse | |
| `--verify-bounds` | | Verify waste bounds | |
| `--verify-isolation` | | Verify pair isolation | |
| `--verify-adversarial` | | Adversarial worst-case analysis | |
| `--verify-all` | | Run all security checks | |
| `--detailed` | | Detailed analysis output | |
| `--quiet` | `-q` | Minimal output | |

### Key Formulas

```
Safety condition (forward):  next_index < partner_last_known - d
Safety condition (backward): next_index > partner_last_known + d

Pair A indices: [0, n/2)
Pair B indices: [n/2, n)

Max waste S.1/S.2: n/2 + d
Max waste S.4: 2d
```