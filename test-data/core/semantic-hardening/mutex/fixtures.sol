// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

abstract contract Vault {
    mapping(address => uint256) public balances;
    bool internal entered;
    uint256 internal status = 1;
    address internal holder;
    mapping(uint256 => bool) internal locks;
    function deposit() external payable { balances[msg.sender] += msg.value; }
    function fund() external payable {}
    function withdraw() external virtual;
}

contract NoGuard is Vault {
    function withdraw() external override { uint256 n=balances[msg.sender]; require(n>0); (bool ok,)=msg.sender.call{value:n}(""); require(ok); balances[msg.sender]=0; }
}
contract EmptyName is Vault {
    modifier nonReentrant(){_;}
    function withdraw() external override nonReentrant { uint256 n=balances[msg.sender]; require(n>0); (bool ok,)=msg.sender.call{value:n}(""); require(ok); balances[msg.sender]=0; }
}
contract SameValue is Vault {
    modifier guard(){require(!entered);entered=false;_;}
    function withdraw() external override guard { uint256 n=balances[msg.sender]; require(n>0); (bool ok,)=msg.sender.call{value:n}(""); require(ok); balances[msg.sender]=0; }
}
contract WeakPredicate is Vault {
    modifier guard(){require(status<3);status=2;_;status=1;}
    function withdraw() external override guard { uint256 n=balances[msg.sender]; require(n>0); (bool ok,)=msg.sender.call{value:n}(""); require(ok); balances[msg.sender]=0; }
}
contract ConditionalAcquire is Vault {
    modifier guard(){require(!entered);if(false){entered=true;}_;entered=false;}
    function withdraw() external override guard { uint256 n=balances[msg.sender]; require(n>0); (bool ok,)=msg.sender.call{value:n}(""); require(ok); balances[msg.sender]=0; }
}
contract EarlyRelease is Vault {
    modifier guard(){require(!entered);entered=true;entered=false;_;}
    function withdraw() external override guard { uint256 n=balances[msg.sender]; require(n>0); (bool ok,)=msg.sender.call{value:n}(""); require(ok); balances[msg.sender]=0; }
}
contract DifferentKey is Vault {
    modifier guard(){require(!locks[0]);locks[1]=true;_;locks[1]=false;}
    function withdraw() external override guard { uint256 n=balances[msg.sender]; require(n>0); (bool ok,)=msg.sender.call{value:n}(""); require(ok); balances[msg.sender]=0; }
}
contract ObservationalIf is Vault {
    modifier guard(){if(entered){} entered=true;_;entered=false;}
    function withdraw() external override guard { uint256 n=balances[msg.sender]; require(n>0); (bool ok,)=msg.sender.call{value:n}(""); require(ok); balances[msg.sender]=0; }
}
contract SafeBool is Vault {
    modifier guard(){require(!entered);entered=true;_;entered=false;}
    function withdraw() external override guard { uint256 n=balances[msg.sender]; require(n>0); (bool ok,)=msg.sender.call{value:n}(""); require(ok); balances[msg.sender]=0; }
}
contract SafeStatus is Vault {
    modifier guard(){require(status!=2);status=2;_;status=1;}
    function withdraw() external override guard { uint256 n=balances[msg.sender]; require(n>0); (bool ok,)=msg.sender.call{value:n}(""); require(ok); balances[msg.sender]=0; }
}
contract SafeAddress is Vault {
    modifier guard(){require(holder==address(0));holder=msg.sender;_;holder=address(0);}
    function withdraw() external override guard { uint256 n=balances[msg.sender]; require(n>0); (bool ok,)=msg.sender.call{value:n}(""); require(ok); balances[msg.sender]=0; }
}
contract SafeIfRevert is Vault {
    modifier guard(){if(entered){revert();}entered=true;_;entered=false;}
    function withdraw() external override guard { uint256 n=balances[msg.sender]; require(n>0); (bool ok,)=msg.sender.call{value:n}(""); require(ok); balances[msg.sender]=0; }
}
contract SafeHelper is Vault {
    function acquire() internal { require(!entered);entered=true; }
    function release() internal { entered=false; }
    modifier guard(){acquire();_;release();}
    function withdraw() external override guard { uint256 n=balances[msg.sender]; require(n>0); (bool ok,)=msg.sender.call{value:n}(""); require(ok); balances[msg.sender]=0; }
}
contract SafeBody is Vault {
    function withdraw() external override { require(!entered);entered=true;uint256 n=balances[msg.sender]; require(n>0); (bool ok,)=msg.sender.call{value:n}(""); require(ok); balances[msg.sender]=0;entered=false; }
}
contract SafeMapping is Vault {
    modifier guard(){require(!locks[0]);locks[0]=true;_;locks[0]=false;}
    function withdraw() external override guard { uint256 n=balances[msg.sender]; require(n>0); (bool ok,)=msg.sender.call{value:n}(""); require(ok); balances[msg.sender]=0; }
}
contract SafeTransient is Vault {
    modifier guard(){assembly { if tload(0) { revert(0,0) } tstore(0,1) }_;assembly { tstore(0,0) }}
    function withdraw() external override guard { uint256 n=balances[msg.sender]; require(n>0); (bool ok,)=msg.sender.call{value:n}(""); require(ok); balances[msg.sender]=0; }
}
