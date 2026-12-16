// SPDX-License-Identifier: MIT
// The same features as the vulnerable fixtures, written safely. The analyzer
// should report no High or Medium findings here.
pragma solidity 0.8.28;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract SafeBank {
    mapping(address => uint256) public balances;
    bool private locked;

    event Withdrawn(address indexed who, uint256 amount);

    modifier nonReentrant() {
        require(!locked, "reentrant");
        locked = true;
        _;
        locked = false;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external nonReentrant {
        uint256 amount = balances[msg.sender];
        balances[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        emit Withdrawn(msg.sender, amount);
    }
}

contract SafeTreasury {
    address public owner = msg.sender;
    address public treasury;
    IERC20 public immutable token;

    event TreasuryChanged(address oldTreasury, address newTreasury);

    constructor(IERC20 token_) {
        token = token_;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function setTreasury(address newTreasury) external onlyOwner {
        require(newTreasury != address(0), "zero");
        emit TreasuryChanged(treasury, newTreasury);
        treasury = newTreasury;
    }

    function sweep(uint256 amount) external onlyOwner {
        require(token.transfer(treasury, amount), "transfer failed");
    }
}
