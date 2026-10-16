pragma solidity ^0.8.20;

contract WorkflowBaseline {
    mapping(address => uint256) internal balances;

    function deposit(uint256 amount) external {
        balances[msg.sender] += amount;
    }

    function balanceOf(address account) external view returns (uint256) {
        return balances[account];
    }
}
