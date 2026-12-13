// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract TxOriginAuth {
    address public owner;
    constructor() { owner = msg.sender; }
    function isOwner() external view returns (bool) {
        return tx.origin == owner;
    }
}
