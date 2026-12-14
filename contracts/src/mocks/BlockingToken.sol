// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

contract BlockingToken {
    string public constant name = "BlockingToken";
    string public constant symbol = "BLOCK";
    uint8 public constant decimals = 18;
    uint256 public totalSupply;

    error RecipientBlocked(address account);

    mapping(address => bool) public blocked;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    modifier recipientAllowed(address to) {
        if (blocked[to]) revert RecipientBlocked(to);
        _;
    }

    function blockAccount(address account) external {
        blocked[account] = true;
    }

    function unblockAccount(address account) external {
        blocked[account] = false;
    }

    function mint(address to, uint256 amount) external recipientAllowed(to) {
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external recipientAllowed(to) returns (bool) {
        _transfer(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount)
        external
        recipientAllowed(to)
        returns (bool)
    {
        uint256 currentAllowance = allowance[from][msg.sender];
        if (currentAllowance != type(uint256).max) {
            require(currentAllowance >= amount, "insufficient allowance");
            allowance[from][msg.sender] = currentAllowance - amount;
        }
        _transfer(from, to, amount);
        return true;
    }

    function _transfer(address from, address to, uint256 amount) internal {
        require(to != address(0), "zero recipient");
        uint256 fromBalance = balanceOf[from];
        require(fromBalance >= amount, "insufficient balance");
        balanceOf[from] = fromBalance - amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
    }
}
