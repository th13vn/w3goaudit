pragma solidity ^0.8.20;

contract WorkflowUnsupported {
    function invoke(uint256 value) external {
        function(uint256) internal returns (uint256) handler = _step;
        handler(value);
    }

    function _step(uint256 value) internal pure returns (uint256) {
        return value;
    }

    function raw(address target) external {
        assembly {
            let ok := call(gas(), target, 0, 0, 0, 0, 0)
            if iszero(ok) {
                revert(0, 0)
            }
        }
    }
}
