// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;
import "./fixtures.sol";

contract ConstantUnitVulnerable is Vault {
 uint constant BLOCKED=1 minutes;
 modifier guard(){require(status!=BLOCKED);status=1 seconds;_;status=0;}
 function withdraw() external override guard {uint n=balances[msg.sender];require(n>0);(bool ok,)=msg.sender.call{value:n}("");require(ok);balances[msg.sender]=0;}
}
contract ConstantUnitSafe is Vault {
 uint constant BLOCKED=1 minutes;
 modifier guard(){require(status!=BLOCKED);status=60 seconds;_;status=0;}
 function withdraw() external override guard {uint n=balances[msg.sender];require(n>0);(bool ok,)=msg.sender.call{value:n}("");require(ok);balances[msg.sender]=0;}
}
contract AssemblyDeleteReset is Vault {
 modifier guard(){assembly{if sload(1){revert(0,0)}sstore(1,1)}delete entered;_;}
 function withdraw() external override guard {uint n=balances[msg.sender];require(n>0);(bool ok,)=msg.sender.call{value:n}("");require(ok);balances[msg.sender]=0;}
}
contract AssemblyIncrementReset is Vault {
 modifier guard(){assembly{if eq(sload(2),2){revert(0,0)}sstore(2,2)}status++;_;}
 function withdraw() external override guard {uint n=balances[msg.sender];require(n>0);(bool ok,)=msg.sender.call{value:n}("");require(ok);balances[msg.sender]=0;}
}
contract DeleteRelease is Vault {
 modifier guard(){require(!entered);entered=true;delete entered;_;}
 function withdraw() external override guard {uint n=balances[msg.sender];require(n>0);(bool ok,)=msg.sender.call{value:n}("");require(ok);balances[msg.sender]=0;}
}
contract TernaryAcquire is Vault {
 function acquire() internal returns(bool){entered=true;return true;}
 modifier guard(){require(!entered);bool chosen=status>1?acquire():false;_;}
 function withdraw() external override guard {uint n=balances[msg.sender];require(n>0);(bool ok,)=msg.sender.call{value:n}("");require(ok);balances[msg.sender]=0;}
}
contract ShortCircuitAcquire is Vault {
 function acquire() internal returns(bool){entered=true;return true;}
 modifier guard(){require(!entered);bool chosen=status>1&&acquire();_;}
 function withdraw() external override guard {uint n=balances[msg.sender];require(n>0);(bool ok,)=msg.sender.call{value:n}("");require(ok);balances[msg.sender]=0;}
}
contract TransientEarlyRelease is Vault {
 modifier guard(){assembly{if tload(0){revert(0,0)}tstore(0,1)tstore(0,0)}_;}
 function withdraw() external override guard {uint n=balances[msg.sender];require(n>0);(bool ok,)=msg.sender.call{value:n}("");require(ok);balances[msg.sender]=0;}
}
contract ResetSibling is Vault {
 function reset() external {entered=false;}
 modifier guard(){require(!entered);entered=true;_;entered=false;}
 function withdraw() external override guard {uint n=balances[msg.sender];require(n>0);(bool ok,)=msg.sender.call{value:n}("");require(ok);balances[msg.sender]=0;}
}
contract ConstantStatus is Vault {
 uint constant LOCKED=2;
 modifier guard(){require(status!=LOCKED);status=LOCKED;_;status=1;}
 function withdraw() external override guard {uint n=balances[msg.sender];require(n>0);(bool ok,)=msg.sender.call{value:n}("");require(ok);balances[msg.sender]=0;}
}
contract HelperBinding is Vault {
 function acquire(bool value) internal {require(!entered);entered=value;}
 modifier guard(){acquire(true);_;entered=false;}
 function withdraw() external override guard {uint n=balances[msg.sender];require(n>0);(bool ok,)=msg.sender.call{value:n}("");require(ok);balances[msg.sender]=0;}
}
contract TwoPlaceholders is Vault {
 modifier guard(){require(!entered);entered=true;_;_;entered=false;}
 function withdraw() external override guard {uint n=balances[msg.sender];if(n>0){(bool ok,)=msg.sender.call{value:n}("");require(ok);balances[msg.sender]=0;}}
}
