pragma solidity ^0.8.20;

interface WorkflowToken {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract WorkflowBranches {
    bool public paused;
    mapping(address => uint256) internal balances;

    modifier whenNotPaused() {
        require(!paused, "paused");
        _;
    }

    function deposit(uint256 amount, bool stake) external whenNotPaused {
        if (amount == 0) {
            return;
        }
        if (stake) {
            balances[msg.sender] += amount;
        } else {
            balances[msg.sender] += amount / 2;
        }
        for (uint256 i = 0; i < amount; i++) {
            if (i == 3) {
                break;
            }
            balances[msg.sender] += 1;
        }
    }

    function pull(WorkflowToken token, uint256 amount) external {
        bool ok = token.transferFrom(msg.sender, address(this), amount);
        require(ok, "transfer failed");
    }
}
