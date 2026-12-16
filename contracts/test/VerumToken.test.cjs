const { expect } = require("chai");
const { ethers } = require("hardhat");

describe("VerumToken", () => {
  async function deploy() {
    const [owner, other] = await ethers.getSigners();
    const token = await ethers.deployContract("VerumToken", [owner.address]);
    return { token, owner, other };
  }

  it("has the right name, symbol, decimals and supply", async () => {
    const { token, owner } = await deploy();
    expect(await token.name()).to.equal("Verum Protocol");
    expect(await token.symbol()).to.equal("VERUM");
    expect(await token.decimals()).to.equal(18n);
    const supply = ethers.parseEther("1000000000");
    expect(await token.totalSupply()).to.equal(supply);
    expect(await token.balanceOf(owner.address)).to.equal(supply);
  });

  it("transfers", async () => {
    const { token, owner, other } = await deploy();
    await token.transfer(other.address, ethers.parseEther("5"));
    expect(await token.balanceOf(other.address)).to.equal(ethers.parseEther("5"));
  });

  it("lets a holder burn their own tokens, shrinking supply", async () => {
    const { token, owner } = await deploy();
    await token.burn(ethers.parseEther("100"));
    expect(await token.totalSupply()).to.equal(ethers.parseEther("999999900"));
  });

  it("does not let anyone burn someone else's tokens without allowance", async () => {
    const { token, owner, other } = await deploy();
    await expect(token.connect(other).burnFrom(owner.address, 1n)).to.be.reverted;
  });

  it("has no mint function", async () => {
    const { token } = await deploy();
    expect(token.interface.getFunction("mint")).to.equal(null);
  });

  it("rejects a zero recipient", async () => {
    await expect(ethers.deployContract("VerumToken", [ethers.ZeroAddress])).to.be.revertedWith("recipient is zero");
  });
});
