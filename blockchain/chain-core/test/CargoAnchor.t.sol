// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {CargoAnchor} from "../src/CargoAnchor.sol";

contract CargoAnchorTest is Test {
    CargoAnchor c;
    bytes32 constant H1 = keccak256("record one");
    bytes32 constant H2 = keccak256("record two");

    event Anchored(bytes32 indexed recordHash, uint8 eventType, uint32 index, uint64 time);

    function setUp() public {
        c = new CargoAnchor();
    }

    function test_OwnerIsDeployer() public view {
        assertEq(c.owner(), address(this));
    }

    function test_AnchorStoresAndCounts() public {
        vm.warp(1_765_000_000);
        uint32 i1 = c.anchor(H1, 1);
        uint32 i2 = c.anchor(H2, 2);
        assertEq(i1, 1);
        assertEq(i2, 2);
        assertEq(c.count(), 2);
        (uint64 t, uint8 e, uint32 idx) = c.anchoredAt(H2);
        assertEq(t, 1_765_000_000);
        assertEq(e, 2);
        assertEq(idx, 2);
    }

    function test_UnknownHashIsZero() public view {
        (uint64 t, uint8 e, uint32 idx) = c.anchoredAt(H1);
        assertEq(t, 0);
        assertEq(e, 0);
        assertEq(idx, 0);
    }

    function test_EmitsEvent() public {
        vm.warp(1_765_000_000);
        vm.expectEmit(true, false, false, true);
        emit Anchored(H1, 1, 1, 1_765_000_000);
        c.anchor(H1, 1);
    }

    function test_RevertWhen_NotOwner() public {
        vm.prank(address(0xBEEF));
        vm.expectRevert(CargoAnchor.NotOwner.selector);
        c.anchor(H1, 1);
    }

    function test_RevertWhen_Duplicate() public {
        c.anchor(H1, 1);
        vm.expectRevert(abi.encodeWithSelector(CargoAnchor.AlreadyAnchored.selector, H1));
        c.anchor(H1, 1);
    }

    function test_RevertWhen_BadEventType() public {
        vm.expectRevert(abi.encodeWithSelector(CargoAnchor.BadEventType.selector, uint8(0)));
        c.anchor(H1, 0);
        vm.expectRevert(abi.encodeWithSelector(CargoAnchor.BadEventType.selector, uint8(5)));
        c.anchor(H1, 5);
    }
}
