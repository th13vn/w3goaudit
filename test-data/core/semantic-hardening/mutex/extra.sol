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
contract AggregateCopyReset is Vault {
 struct Cell{bool locked;} Cell cell;Cell other;
 modifier guard(){require(!cell.locked);cell.locked=true;cell=other;_;}
 function withdraw() external override guard {uint n=balances[msg.sender];require(n>0);(bool ok,)=msg.sender.call{value:n}("");require(ok);balances[msg.sender]=0;}
}
contract ModifierShadowReset is Vault {
 modifier outer(bool v){require(!entered);entered=true;_;entered=v;uint n=balances[msg.sender];require(n>0);(bool ok,)=msg.sender.call{value:n}("");require(ok);balances[msg.sender]=0;}
 modifier inner(bool v){_;}
 function withdraw() external override outer(false) inner(true) {}
}
contract SequentialReset is Vault {
 bool otherLock;
 modifier guard(){require(!entered&&!otherLock);entered=true;otherLock=true;_;entered=false;otherLock=false;}
 function clearA() external{entered=false;}
 function clearB() external{otherLock=false;}
 function withdraw() external override guard {uint n=balances[msg.sender];require(n>0);(bool ok,)=msg.sender.call{value:n}("");require(ok);balances[msg.sender]=0;}
}
abstract contract VirtualGuardBase is Vault {
 modifier guard() virtual {require(!entered);entered=true;_;entered=false;}
 function withdraw() external override guard {uint n=balances[msg.sender];require(n>0);(bool ok,)=msg.sender.call{value:n}("");require(ok);balances[msg.sender]=0;}
}
contract VirtualGuardReset is VirtualGuardBase {modifier guard() override{_;}}
contract DeadSiblingSafe is Vault {
 modifier guard(){require(!entered);entered=true;_;entered=false;}
 function unrelated() external{if(false){balances[msg.sender]=0;}(bool ok,)=msg.sender.call("");require(ok);}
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
