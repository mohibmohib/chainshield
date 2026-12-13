// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract LowLevelCall {
    function forward(address target, bytes calldata data) external payable returns (bool) {
        (bool ok, ) = target.call{value: msg.value}(data);
        return ok;
    }
}
