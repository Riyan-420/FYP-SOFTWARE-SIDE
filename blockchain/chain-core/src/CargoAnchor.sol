// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title CargoAnchor: one fingerprint (hash) per Mehfooz Cargo record.
/// @notice Only hashes go on chain. The readings themselves stay in the server's database.
contract CargoAnchor {
    /// One stored fingerprint. index starts at 1, so index 0 means "never anchored".
    struct Anchor {
        uint64 time;      // block time when it was sealed
        uint8 eventType;  // 1 READING, 2 GATE_IN, 3 GATE_OUT, 4 TRIP_END (reserved)
        uint32 index;     // order of sealing, rises by one each time
    }

    address public immutable owner; // the project (server) wallet
    uint32 public count;            // how many fingerprints so far
    mapping(bytes32 => Anchor) private anchors;

    event Anchored(bytes32 indexed recordHash, uint8 eventType, uint32 index, uint64 time);

    error NotOwner();
    error AlreadyAnchored(bytes32 recordHash);
    error BadEventType(uint8 eventType);

    constructor() {
        owner = msg.sender;
    }

    /// Seal one record's fingerprint. Owner only; the same hash cannot be sealed twice.
    function anchor(bytes32 recordHash, uint8 eventType) external returns (uint32 index) {
        if (msg.sender != owner) revert NotOwner();
        if (eventType == 0 || eventType > 4) revert BadEventType(eventType);
        if (anchors[recordHash].index != 0) revert AlreadyAnchored(recordHash);
        index = ++count;
        anchors[recordHash] = Anchor(uint64(block.timestamp), eventType, index);
        emit Anchored(recordHash, eventType, index, uint64(block.timestamp));
    }

    /// Look up a fingerprint. Returns all zeros if it was never sealed.
    function anchoredAt(bytes32 recordHash) external view returns (uint64 time, uint8 eventType, uint32 index) {
        Anchor memory a = anchors[recordHash];
        return (a.time, a.eventType, a.index);
    }
}
