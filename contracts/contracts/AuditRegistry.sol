// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";

/**
 * @title AuditRegistry
 * @notice Tamper-evident registry of ChainShield PDF report and source SHA-256 fingerprints.
 *         Registration proves integrity against the recorded hash; it does not certify
 *         that a smart contract is free of vulnerabilities.
 */
contract AuditRegistry is AccessControl {
    bytes32 public constant ISSUER_ROLE = keccak256("ISSUER_ROLE");

    struct AuditRecord {
        bytes32 reportHash;
        bytes32 sourceHash;
        address issuer;
        uint64 registeredAt;
        bool revoked;
        bool exists;
    }

    mapping(bytes32 => AuditRecord) private _records;

    event AuditRegistered(
        bytes32 indexed auditId,
        bytes32 indexed reportHash,
        bytes32 indexed sourceHash,
        address issuer,
        uint64 registeredAt
    );

    event AuditRevoked(
        bytes32 indexed auditId,
        address indexed revoker,
        uint64 revokedAt
    );

    error ZeroAuditId();
    error ZeroHash();
    error AuditAlreadyExists(bytes32 auditId);
    error AuditNotFound(bytes32 auditId);
    error AuditAlreadyRevoked(bytes32 auditId);

    constructor(address initialAdmin, address initialIssuer) {
        _grantRole(DEFAULT_ADMIN_ROLE, initialAdmin);
        if (initialIssuer != address(0)) {
            _grantRole(ISSUER_ROLE, initialIssuer);
        }
    }

    function registerAudit(
        bytes32 auditId,
        bytes32 reportHash,
        bytes32 sourceHash
    ) external onlyRole(ISSUER_ROLE) {
        if (auditId == bytes32(0)) revert ZeroAuditId();
        if (reportHash == bytes32(0) || sourceHash == bytes32(0)) revert ZeroHash();
        if (_records[auditId].exists) revert AuditAlreadyExists(auditId);

        uint64 ts = uint64(block.timestamp);
        _records[auditId] = AuditRecord({
            reportHash: reportHash,
            sourceHash: sourceHash,
            issuer: msg.sender,
            registeredAt: ts,
            revoked: false,
            exists: true
        });

        emit AuditRegistered(auditId, reportHash, sourceHash, msg.sender, ts);
    }

    function verifyAudit(
        bytes32 auditId,
        bytes32 suppliedReportHash
    ) external view returns (bool) {
        AuditRecord storage rec = _records[auditId];
        if (!rec.exists || rec.revoked) {
            return false;
        }
        return rec.reportHash == suppliedReportHash;
    }

    function getAudit(bytes32 auditId) external view returns (AuditRecord memory) {
        if (!_records[auditId].exists) revert AuditNotFound(auditId);
        return _records[auditId];
    }

    function revokeAudit(bytes32 auditId) external onlyRole(ISSUER_ROLE) {
        AuditRecord storage rec = _records[auditId];
        if (!rec.exists) revert AuditNotFound(auditId);
        if (rec.revoked) revert AuditAlreadyRevoked(auditId);

        rec.revoked = true;
        emit AuditRevoked(auditId, msg.sender, uint64(block.timestamp));
    }
}
