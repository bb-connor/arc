// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

contract ReentrantToken {
    string public constant name = "ReentrantToken";
    string public constant symbol = "REENTER";
    uint8 public constant decimals = 18;
    uint256 public totalSupply;

    address private callbackTarget;
    bytes private callbackData;
    bool public attempted;
    bool public reverted;
    bytes public revertData;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    function arm(address target, bytes calldata data) external {
        require(target != address(0), "zero target");
        callbackTarget = target;
        callbackData = data;
        attempted = false;
        reverted = false;
        delete revertData;
    }

    function mint(address to, uint256 amount) external {
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _transfer(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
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
        if (from != address(0) && from == callbackTarget) {
            // Keep the target funded during the callback. An empty balance
            // must not be the reason a duplicate payment fails.
            bytes memory data = callbackData;
            delete callbackTarget;
            delete callbackData;
            attempted = true;
            (bool success, bytes memory result) = from.call(data);
            reverted = !success;
            if (!success) revertData = result;
        }
        uint256 fromBalance = balanceOf[from];
        require(fromBalance >= amount, "insufficient balance");
        balanceOf[from] = fromBalance - amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
    }
}
