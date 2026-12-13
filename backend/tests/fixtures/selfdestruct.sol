// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract SelfDestructable {
    address payable public owner;
    constructor() { owner = payable(msg.sender); }
    function close() external {
        require(msg.sender == owner, "Only owner");
        selfdestruct(owner);
    }
}
