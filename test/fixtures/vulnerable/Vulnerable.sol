// SPDX-License-Identifier: MIT
// Deliberately vulnerable contracts: each one should trigger a specific detector.
// Never deploy these.
pragma solidity ^0.8.20;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

interface IAggregator {
    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80);
}

// reentrancy-cei: ETH sent before the balance is cleared
contract ReentrantBank {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balances[msg.sender] = 0;
    }
}

// unprotected-initializer
contract OpenInit {
    address public owner;

    function initialize(address owner_) external {
        owner = owner_;
    }
}

// arbitrary-call + unchecked-lowlevel
contract Executor {
    function exec(address target, bytes calldata data) external {
        target.call(data);
    }
}

// delegatecall to a caller-chosen address
contract DelegateRunner {
    address public owner;

    function run(address impl, bytes calldata data) external returns (bytes memory) {
        (bool ok, bytes memory ret) = impl.delegatecall(data);
        require(ok);
        return ret;
    }
}

// tx-origin
contract OriginWallet {
    address public owner = msg.sender;

    function pay(address payable to, uint256 amount) external {
        require(tx.origin == owner, "not owner");
        to.transfer(amount);
    }

    receive() external payable {}
}

// open-upgrade: _authorizeUpgrade has no access check
abstract contract UUPSUpgradeable {
    function upgradeToAndCall(address newImplementation, bytes memory data) public payable virtual {
        _authorizeUpgrade(newImplementation);
        _upgradeToAndCallUUPS(newImplementation, data);
    }

    function _authorizeUpgrade(address newImplementation) internal virtual;

    function _upgradeToAndCallUUPS(address impl, bytes memory data) private {
        assembly {
            sstore(0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc, impl)
        }
        if (data.length > 0) {
            (bool ok, ) = impl.delegatecall(data);
            require(ok);
        }
    }
}

contract OpenUpgrade is UUPSUpgradeable {
    function _authorizeUpgrade(address) internal override {}
}

// signature-replay + raw-ecrecover
contract Airdrop {
    address public signer;
    IERC20 public token;

    function claim(address to, uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encodePacked(to, amount));
        address who = ecrecover(digest, v, r, s);
        require(who == signer, "bad sig");
        require(token.transfer(to, amount));
    }
}

// stale-oracle
contract PricedMinter {
    IAggregator public feed;
    mapping(address => uint256) public credit;

    function buy() external payable {
        (, int256 answer, , , ) = feed.latestRoundData();
        credit[msg.sender] += msg.value * uint256(answer);
    }
}

// msgvalue-loop
contract BatchBuyer {
    mapping(address => uint256) public paid;

    function buyMany(address[] calldata who) external payable {
        for (uint256 i = 0; i < who.length; i++) {
            paid[who[i]] += msg.value;
        }
    }
}

// unsafe-erc20
contract Payout {
    IERC20 public token;

    function pay(address to, uint256 amount) external {
        token.transfer(to, amount);
    }
}

// locked-ether
contract Piggy {
    mapping(address => uint256) public saved;

    function save() external payable {
        saved[msg.sender] += msg.value;
    }
}

// unbounded-loop: anyone can grow the array that every call iterates
contract Registry {
    address[] public members;
    uint256 public total;

    function join() external {
        members.push(msg.sender);
        for (uint256 i = 0; i < members.length; i++) {
            total += 1;
        }
    }
}

// missing-event + missing-zero-check on a privileged setter
contract Treasury {
    address public owner = msg.sender;
    address public treasury;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function setTreasury(address newTreasury) external onlyOwner {
        treasury = newTreasury;
    }
}

// weak-randomness + selfdestruct
contract Lottery {
    function draw() external view returns (uint256) {
        return uint256(keccak256(abi.encode(block.prevrandao, block.timestamp))) % 100;
    }

    function kill() external {
        selfdestruct(payable(msg.sender));
    }
}
