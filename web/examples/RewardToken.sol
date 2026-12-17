// SPDX-License-Identifier: MIT
// Example: an OpenZeppelin-based token with an owner-only mint and a public
// claim. Imports are fetched from GitHub so inherited checks resolve.
pragma solidity ^0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";

contract RewardToken is ERC20, Ownable {
    bytes32 public merkleRoot;
    mapping(address => bool) public claimed;
    address public treasury;

    constructor(address owner_) ERC20("Reward", "RWD") Ownable(owner_) {}

    function mint(address to, uint256 amount) external onlyOwner {
        _mint(to, amount);
    }

    function setMerkleRoot(bytes32 root) external onlyOwner {
        merkleRoot = root;
    }

    function setTreasury(address t) external onlyOwner {
        treasury = t;
    }

    function claim(uint256 amount, bytes32[] calldata proof) external {
        require(!claimed[msg.sender], "claimed");
        bytes32 leaf = keccak256(bytes.concat(keccak256(abi.encode(msg.sender, amount))));
        require(MerkleProof.verify(proof, merkleRoot, leaf), "bad proof");
        claimed[msg.sender] = true;
        _mint(msg.sender, amount);
    }

    function sweep() external {
        (bool ok, ) = treasury.call{value: address(this).balance}("");
        require(ok);
    }

    receive() external payable {}
}
