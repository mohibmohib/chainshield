// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract TimestampLottery {
    function isWinningBlock() external view returns (bool) {
        return block.timestamp % 7 == 0;
    }
}
